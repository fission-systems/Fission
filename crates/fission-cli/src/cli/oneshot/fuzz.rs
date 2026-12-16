//! `fission_cli fuzz`: hand the arguments to `fission_fuzz` and print its
//! report. Everything the search decides lives in that crate; this file only
//! turns flags and files into its typed configuration.

use crate::cli::args::FuzzArgs;
use anyhow::Result;

#[cfg(not(feature = "fuzz"))]
pub(crate) fn run(args: &FuzzArgs) -> Result<()> {
    let _ = args;
    anyhow::bail!("Fuzzing support is not compiled into this build. Rebuild with --features fuzz.");
}

#[cfg(feature = "fuzz")]
pub(crate) fn run(args: &FuzzArgs) -> Result<()> {
    use crate::cli::args::FuzzFeedbackArg;
    use anyhow::Context;
    use fission_fuzz::{ArgSpec, Feedback, FuzzConfig, HarnessSpec, ProgramInput};

    let seeds = match &args.corpus {
        Some(dir) => read_seed_dir(dir)?,
        None => Vec::new(),
    };
    let dictionary = match &args.dict {
        Some(path) => parse_dictionary(
            &std::fs::read_to_string(path)
                .map_err(crate::cli::contract::mark_input_read_error)
                .with_context(|| format!("failed to read {}", path.display()))?,
        )?,
        None => Vec::new(),
    };
    let config = FuzzConfig {
        seed: args.seed,
        max_execs: args.execs,
        max_inst_per_exec: args.max_inst,
        max_input_len: args.max_len,
        feedback: match args.feedback {
            FuzzFeedbackArg::Coverage => Feedback::Coverage,
            FuzzFeedbackArg::None => Feedback::None,
            FuzzFeedbackArg::Random => Feedback::Random,
        },
        dictionary,
        seeds,
        minimize_execs: args.minimize_execs,
        stop_on_crash: args.stop_on_crash,
        snapshot_at: args.snapshot_at,
        cmplog: !args.no_cmplog,
        host_files: args.host_files.into(),
        ..FuzzConfig::default()
    };

    // clap requires exactly one of the three.
    let (label, report) = match (&args.minidump, &args.snapshot, &args.binary) {
        (Some(minidump), _, _) => {
            validate_input_file(minidump)?;
            let files = match &args.sibling_dir {
                Some(dir) => read_dir_files(dir)?,
                None => Vec::new(),
            };
            let entry = args
                .minidump_entry
                .map(|v| {
                    u32::try_from(v).map_err(|_| {
                        anyhow::anyhow!("--minidump-entry 0x{v:x} exceeds 32-bit address space")
                    })
                })
                .transpose()?;
            let filespec_path = args
                .filespec_path
                .map(|v| {
                    u32::try_from(v).map_err(|_| {
                        anyhow::anyhow!("--filespec-path 0x{v:x} exceeds 32-bit address space")
                    })
                })
                .transpose()?
                .unwrap_or(0);
            let md_args = if args.minidump_args.is_empty() {
                None
            } else {
                Some(
                    args.minidump_args
                        .iter()
                        .map(|&v| {
                            u32::try_from(v).map_err(|_| {
                                anyhow::anyhow!("--minidump-arg 0x{v:x} does not fit in 32 bits")
                            })
                        })
                        .collect::<Result<Vec<_>>>()?,
                )
            };
            let opts = fission_fuzz::MinidumpOptions {
                thread_id: args.thread_id,
                entry,
                args: md_args,
                filespec_path,
            };
            let report = fission_fuzz::fuzz_minidump(
                minidump,
                &opts,
                args.target_modules.clone(),
                files,
                &config,
                args.out.as_deref(),
            )?;
            (minidump, report)
        }
        (None, Some(snapshot), _) => {
            validate_input_file(snapshot)?;
            let files = match &args.sibling_dir {
                Some(dir) => read_dir_files(dir)?,
                None => Vec::new(),
            };
            let report = fission_fuzz::fuzz_snapshot(
                snapshot,
                args.target_modules.clone(),
                files,
                &config,
                args.out.as_deref(),
            )?;
            (snapshot, report)
        }
        (None, None, Some(binary)) => {
            validate_input_file(binary)?;
            let spec = if args.is_function() {
                let address = match (args.addr, args.name.as_deref()) {
                    (Some(address), _) => address,
                    (None, Some(name)) => {
                        let mut binary = crate::cli::unpack::load_analysed(binary)?;
                        fission_static::analysis::discover_functions_with_runtime(&mut binary);
                        super::function_select::select_function_address_by_name(&binary, name)?
                    }
                    (None, None) => unreachable!("is_function"),
                };
                let fn_args = if args.args.is_empty() {
                    vec![ArgSpec::InputPtr, ArgSpec::InputLen]
                } else {
                    args.args
                        .iter()
                        .map(|a| a.parse::<ArgSpec>())
                        .collect::<Result<Vec<_>>>()?
                };
                HarnessSpec::Function {
                    address,
                    args: fn_args,
                }
            } else {
                HarnessSpec::Program {
                    input: match &args.file {
                        Some(path) => ProgramInput::File(path.clone()),
                        None => ProgramInput::Stdin,
                    },
                    args: args.argv.clone(),
                }
            };
            let report = fission_fuzz::fuzz(binary, spec, &config, args.out.as_deref())?;
            (binary, report)
        }
        (None, None, None) => unreachable!("clap requires the binary, --snapshot, or --minidump"),
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "fuzz {}: {} execs, {} edges, corpus {}, {} crash(es), {} timeout(s)",
            label.display(),
            report.execs,
            report.coverage.edges,
            report.corpus.entries,
            report.crashes.len(),
            report.timeouts,
        );
        for crash in &report.crashes {
            println!(
                "  {} {:?} at {} (exec {}), minimized {} bytes: {}",
                crash.id,
                crash.kind,
                crash.pc,
                crash.found_at_exec,
                crash.minimized.len,
                crash.minimized.hex,
            );
        }
        for (reason, count) in &report.emulator_stops {
            println!("  emulator stop x{count}: {reason}");
        }
        if let Some(out) = &args.out {
            println!("  report, corpus and crashes in {}", out.display());
        }
    }
    Ok(())
}

/// The fuzz engine owns binary loading, but input-path classification belongs
/// to the CLI contract. Check the path at this boundary so missing files and
/// directories retain their input error code before the engine wraps them.
#[cfg(feature = "fuzz")]
fn validate_input_file(path: &std::path::Path) -> Result<()> {
    use anyhow::Context;

    let metadata = std::fs::metadata(path)
        .map_err(crate::cli::contract::mark_input_read_error)
        .with_context(|| format!("failed to read input `{}`", path.display()))?;
    if metadata.is_dir() {
        return Err(
            crate::cli::contract::mark_input_read_error(std::io::Error::from(
                std::io::ErrorKind::IsADirectory,
            ))
            .context(format!("failed to read input `{}`", path.display())),
        );
    }
    Ok(())
}

/// Every regular file in `dir`, in file-name order.
#[cfg(feature = "fuzz")]
fn read_seed_dir(dir: &std::path::Path) -> Result<Vec<Vec<u8>>> {
    use anyhow::Context;
    let mut paths: Vec<_> = std::fs::read_dir(dir)
        .map_err(crate::cli::contract::mark_input_read_error)
        .with_context(|| format!("failed to read {}", dir.display()))?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| path.is_file())
        .collect();
    paths.sort();
    paths
        .iter()
        .map(|path| {
            std::fs::read(path)
                .map_err(crate::cli::contract::mark_input_read_error)
                .with_context(|| format!("failed to read {}", path.display()))
        })
        .collect()
}

/// Every regular file in `dir` as `(file name, bytes)`, in file-name order.
#[cfg(feature = "fuzz")]
fn read_dir_files(dir: &std::path::Path) -> Result<Vec<(String, Vec<u8>)>> {
    read_dir_files_within(dir, MAX_SIBLING_BYTES)
}

/// Most bytes `--sibling-dir` holds in memory, all files together.
#[cfg_attr(not(feature = "fuzz"), allow(dead_code))]
const MAX_SIBLING_BYTES: u64 = 256 * 1024 * 1024;

#[cfg_attr(not(feature = "fuzz"), allow(dead_code))]
fn read_dir_files_within(dir: &std::path::Path, cap: u64) -> Result<Vec<(String, Vec<u8>)>> {
    use anyhow::Context;
    let mut paths: Vec<_> = std::fs::read_dir(dir)
        .map_err(crate::cli::contract::mark_input_read_error)
        .with_context(|| format!("failed to read {}", dir.display()))?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| path.is_file())
        .collect();
    paths.sort();
    let mut left = cap;
    paths
        .iter()
        .map(|path| {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            // Read at most one byte past what is left, whatever the size says.
            let mut bytes = Vec::new();
            std::fs::File::open(path)
                .and_then(|file| {
                    std::io::Read::read_to_end(
                        &mut std::io::Read::take(file, left.saturating_add(1)),
                        &mut bytes,
                    )
                })
                .map_err(crate::cli::contract::mark_input_read_error)
                .with_context(|| format!("failed to read {}", path.display()))?;
            left = left
                .checked_sub(bytes.len() as u64)
                .with_context(|| format!("{} holds more than {cap} bytes", dir.display()))?;
            Ok((name, bytes))
        })
        .collect()
}

/// One token per line: `hex:` and hex digits, or the line's bytes as they
/// are. Blank lines and lines starting with `#` are skipped.
#[cfg_attr(not(feature = "fuzz"), allow(dead_code))]
fn parse_dictionary(text: &str) -> Result<Vec<Vec<u8>>> {
    let mut tokens = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let token = match line.trim().strip_prefix("hex:") {
            Some(hex) => decode_hex(hex.trim())
                .ok_or_else(|| anyhow::anyhow!("dictionary line {}: bad hex", n + 1))?,
            None => line.as_bytes().to_vec(),
        };
        tokens.push(token);
    }
    Ok(tokens)
}

#[cfg_attr(not(feature = "fuzz"), allow(dead_code))]
fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{parse_dictionary, read_dir_files_within};

    #[test]
    fn sibling_files_past_the_byte_cap_are_refused() {
        let dir = fission_util::tempdir::tempdir().expect("temp dir");
        std::fs::write(dir.path().join("a.dll"), [0u8; 6]).unwrap();
        std::fs::write(dir.path().join("b.dll"), [0u8; 4]).unwrap();
        assert_eq!(
            read_dir_files_within(dir.path(), 10).expect("fits").len(),
            2
        );
        // Each file fits on its own; together they do not.
        assert!(read_dir_files_within(dir.path(), 9).is_err());
    }

    #[test]
    fn dictionary_lines_are_literal_or_hex() {
        let tokens = parse_dictionary("# magic\nFZ!\n\nhex:7f00ff\n  \n").expect("parse");
        assert_eq!(tokens, vec![b"FZ!".to_vec(), vec![0x7f, 0x00, 0xff]]);
        assert!(parse_dictionary("hex:7").is_err());
        assert!(parse_dictionary("hex:zz").is_err());
    }
}
