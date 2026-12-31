//! The one way a command turns its command line into a loaded program.
//!
//! `decomp` and every other one-shot command, `verify`, `call` and `sandbox`
//! load a binary through [`load_program`], from the same global flags
//! (`--language`, `--arch`, `--member`, `--base`, `--entry`, `--library-path`;
//! see [`GlobalLoadFlags`]). A raw image that `decomp` handles is therefore
//! the image `verify` checks and `call` and `sandbox` run, and the analysis
//! database ([`apply_analysis_db`]) lands on the same tree everywhere.
//!
//! What a command does with the program afterwards (discovery, decompiling,
//! emulating) is its own; only the bytes and the load options are shared.

use super::*;
use crate::cli::args::GlobalLoadFlags;
use crate::cli::contract::MEMBER_SELECTION_FAILED;
use std::path::Path;

/// Force `binary`'s SLEIGH language to `language_id`, bypassing the usual
/// ELF/PE/Mach-O `.opinion`-based auto-detection entirely.
///
/// Most of Fission's ~130 lift-ready languages (see `fission-sleigh`'s
/// runtime-readiness audit -- 100% of constructor templates covered)
/// describe raw-firmware/embedded targets (8-bit MCUs, legacy ISA variants)
/// that never carry an ELF/PE/Mach-O header to auto-detect from -- same as
/// in Ghidra itself, where these need to be picked from a language list,
/// not inferred. This is that manual picker for the CLI.
fn language_descriptor(
    language_id: &str,
) -> Result<fission_core::architecture::ArchitectureDescriptor> {
    let known = fission_core::architecture::known_language_ids()
        .map_err(|e| anyhow::anyhow!("failed to load SLEIGH language manifest: {e}"))?;
    if !known.contains(language_id) {
        let prefix = language_id.split(':').next().unwrap_or(language_id);
        let mut suggestions: Vec<&String> =
            known.iter().filter(|id| id.starts_with(prefix)).collect();
        suggestions.sort();
        anyhow::bail!(
            "unknown --language `{language_id}` (not a lift-ready SLEIGH language id).{}",
            if suggestions.is_empty() {
                String::new()
            } else {
                format!(
                    "\nDid you mean one of:\n  {}",
                    suggestions
                        .iter()
                        .take(15)
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join("\n  ")
                )
            }
        );
    }

    let parts: Vec<&str> = language_id.split(':').collect();
    let [processor, endian, size, variant] = parts[..] else {
        anyhow::bail!(
            "malformed --language id `{language_id}` (expected processor:endian:size:variant)"
        );
    };
    let bitness: u8 = size.parse().map_err(|_| {
        anyhow::anyhow!("malformed --language id `{language_id}`: size `{size}` is not a number")
    })?;

    let endian_word = match endian {
        "LE" | "le" => "little",
        "BE" | "be" => "big",
        other => other,
    };
    Ok(fission_core::architecture::ArchitectureDescriptor {
        processor: processor.to_string(),
        endian: endian_word.to_string(),
        bitness,
        variant: variant.to_string(),
        abi: None,
        raw_machine: "cli-language-override".to_string(),
    })
}

fn apply_language_override(binary: &mut LoadedBinary, language_id: &str) -> Result<()> {
    let architecture = language_descriptor(language_id)?;
    let compiler_spec_id = fission_core::architecture::preferred_compiler_spec_id(language_id)
        .unwrap_or_else(|| "default".to_string());
    binary.load_spec = Some(fission_core::architecture::BinaryLoadSpec::new(
        binary.format.clone(),
        binary.image_base,
        language_id,
        compiler_spec_id,
        "cli-language-override",
    ));
    binary.arch_spec = language_id.to_string();
    binary.is_64bit = architecture.bitness == 64;
    binary.architecture = Some(architecture);
    Ok(())
}

/// `BinaryLoadSpec::source` of a binary whose format took `--language` while
/// loading (Intel HEX, S-record), as opposed to one relabelled after.
const CLI_LOAD_LANGUAGE_SOURCE: &str = "cli-language";

const RAW_NEEDS_LANGUAGE: &str = "--base loads the file as a raw image, which says nothing about \
     what it holds; give --language too (`fission_cli languages` lists the IDs)";
const ENTRY_NEEDS_BASE: &str = "--entry only applies to a raw image; give --base too";

/// Refuse half of the raw-image flags. A program is refused by the steps of its
/// load; `info` on a model file, which loads nothing, asks here.
fn check_raw_flags(flags: &GlobalLoadFlags) -> Result<()> {
    anyhow::ensure!(
        flags.raw_base.is_none() || flags.language.is_some(),
        RAW_NEEDS_LANGUAGE
    );
    anyhow::ensure!(
        flags.raw_entry.is_none() || flags.raw_base.is_some(),
        ENTRY_NEEDS_BASE
    );
    Ok(())
}

/// Why the member `selector` of `path` could not be selected. `info` on the
/// `holder` lists the members, which helps with a wrong name. A member that is a
/// model file was found, and its own message says what to do.
fn member_selection_error(
    error: fission_core::FissionError,
    selector: &str,
    path: &Path,
    holder: &str,
) -> anyhow::Error {
    let listing = if matches!(error, fission_core::FissionError::InputIsModel(_)) {
        String::new()
    } else {
        format!(" (`fission_cli info` on the {holder} lists its members)")
    };
    anyhow::Error::from(error).context(format!(
        "{MEMBER_SELECTION_FAILED} `{selector}` of `{}`{listing}",
        path.display()
    ))
}

/// Load `data` as a raw image mapped at `base`: one executable section
/// holding the whole file, one function at `entry`. A raw image carries no
/// header, so the language is the caller's to give.
fn load_raw_image(
    data: Vec<u8>,
    path: String,
    base: u64,
    entry: Option<u64>,
    language_id: Option<&str>,
) -> Result<LoadedBinary> {
    let language_id = language_id.ok_or_else(|| anyhow::anyhow!(RAW_NEEDS_LANGUAGE))?;
    let architecture = language_descriptor(language_id)?;
    let entry = entry.unwrap_or(base);
    let end = base.checked_add(data.len() as u64).ok_or_else(|| {
        anyhow::anyhow!("--base 0x{base:x} plus the file's size overflows the address space")
    })?;
    anyhow::ensure!(
        (base..end).contains(&entry),
        "--entry 0x{entry:x} is outside the image (0x{base:x}..0x{end:x})"
    );
    let compiler_spec_id = fission_core::architecture::preferred_compiler_spec_id(language_id)
        .unwrap_or_else(|| "default".to_string());
    let hint = fission_loader::loader::formats::raw::RawLoadHint {
        image_base: base,
        entry_point: entry,
        architecture,
        load_spec: fission_core::architecture::BinaryLoadSpec::new(
            "Raw Binary",
            base,
            language_id,
            compiler_spec_id,
            "cli-raw-load",
        ),
    };
    fission_loader::loader::formats::raw::BinaryLoader::parse_with_hint(
        fission_loader::loader::DataBuffer::Heap(data),
        path,
        hint,
    )
    .map_err(|err| anyhow::anyhow!("failed to load raw image: {err}"))
}

/// Where this invocation's analysis database lives, unless it was told not to
/// have one.
pub(crate) fn analysis_db_path(
    binary_path: &std::path::Path,
    explicit: Option<&std::path::Path>,
    disabled: bool,
) -> Option<std::path::PathBuf> {
    if disabled {
        return None;
    }
    Some(match explicit {
        Some(path) => path.to_path_buf(),
        None => fission_project::Project::default_path(binary_path),
    })
}

/// Read the analysis database and put its decisions onto the binary.
///
/// A database for a *different* binary is an error rather than a shrug: its
/// names would land on whatever happens to live at those addresses and the
/// result would read like analysis. A missing one is the ordinary case and
/// says nothing.
pub(crate) fn apply_analysis_db(
    binary_path: &Path,
    flags: &GlobalLoadFlags,
    verbose: bool,
    binary: &mut LoadedBinary,
) -> Result<()> {
    let Some(path) = analysis_db_path(
        binary_path,
        flags.analysis_db.as_deref(),
        flags.no_analysis_db,
    ) else {
        return Ok(());
    };
    let Some(project) =
        fission_project::Project::read(&path).map_err(|e| anyhow::anyhow!("{e}"))?
    else {
        return Ok(());
    };
    let report = project
        .apply(binary)
        .map_err(|e| anyhow::anyhow!("{e} (database: {})", path.display()))?;
    if verbose && report.total_applied() > 0 {
        eprintln!(
            "[*] {} decision(s) ({} name(s), {} signature(s), {} comment(s)) from {}",
            report.total_applied(),
            report.names_applied,
            report.signatures_applied,
            report.comments_applied,
            path.display()
        );
    }
    Ok(())
}

/// What to load and how the command wants it.
pub(crate) struct LoadRequest<'a> {
    pub path: &'a Path,
    pub flags: &'a GlobalLoadFlags,
    /// Replace a statically packed file by the image rebuilt from it. Off for
    /// a command that runs or edits the file's own bytes. A raw image is never
    /// unpacked.
    pub unpack: bool,
    /// An `ar` archive with no `--member` is listed (`info`) instead of
    /// refused.
    pub archive_listing: bool,
    /// Verify `sleigh_specs` + `ghidra_data` and preload the Ghidra no-return
    /// index before loading. Byte-only commands (`sections`, `types`, `patch`,
    /// `hex`, `strings`/`search` without xrefs) leave this false.
    pub require_resources: bool,
    pub verbose: bool,
}

/// A program as the load options describe it.
pub(crate) struct LoadedProgram {
    pub binary: LoadedBinary,
    /// The bytes the loader read: the file, a universal slice or an archive
    /// member, unpacked when `unpack` allowed it.
    pub binary_data: Vec<u8>,
    pub universal: Vec<fission_loader::loader::macho::UniversalSlice>,
    pub archive_member: Option<fission_loader::loader::containers::archive::ArchiveMember>,
    /// Whether `binary_data` is the file (or its slice) itself, as opposed to
    /// an image decoded from it (Intel HEX, S-record).
    pub loaded_bytes_are_the_file: bool,
}

pub(crate) enum Loaded {
    Program(Box<LoadedProgram>),
    ArchiveListing {
        /// What holds the members: `ar archive`, `ZIP archive`, ...
        container: &'static str,
        members: Vec<fission_loader::loader::containers::archive::ArchiveMember>,
        universal: Vec<fission_loader::loader::macho::UniversalSlice>,
        size: usize,
    },
    /// The file is a model file, which holds no program. Returned only to
    /// `info`, which summarizes it; every other caller is refused.
    Model,
}

impl Loaded {
    /// The program, for a caller that has no use for an archive listing or a
    /// model summary.
    pub(crate) fn program(self) -> Result<LoadedProgram> {
        match self {
            Self::Program(program) => Ok(*program),
            Self::ArchiveListing { .. } => {
                anyhow::bail!("an ar archive lists its members; it is not a program")
            }
            // Not asked for: these callers do not set `archive_listing`.
            Self::Model => anyhow::bail!("a model file is not a program"),
        }
    }
}

/// The image an emulator runs: loaded as `decomp` loads it (same raw-image
/// options, same language) but never unpacked, because the guest is the file
/// as it is on disk. Nothing is executed here.
pub(crate) fn load_execution_image(path: &Path, flags: &GlobalLoadFlags) -> Result<LoadedBinary> {
    Ok(load_program(&LoadRequest {
        path,
        flags,
        unpack: false,
        archive_listing: false,
        require_resources: true,
        verbose: false,
    })?
    .program()?
    .binary)
}

/// Load `request.path` the way `decomp` does. Function discovery and the
/// analysis database are the caller's: see [`apply_analysis_db`].
pub(crate) fn load_program(request: &LoadRequest<'_>) -> Result<Loaded> {
    let LoadRequest {
        path,
        flags,
        unpack,
        archive_listing,
        require_resources,
        verbose,
    } = *request;
    // A model file is told from its first bytes: before the whole of it is
    // read, which can be tens of gigabytes, and before any resource is looked
    // for. A raw image is whatever bytes the caller says.
    if flags.raw_base.is_none() || flags.language.is_none() {
        // `info` summarizes one. `--member` and `--arch` select a program
        // inside a file, which a model file does not have.
        let summarized = archive_listing && flags.member.is_none() && flags.arch.is_none();
        if let Err(refusal) = crate::cli::unpack::refuse_model_file(path) {
            if !summarized {
                return Err(refusal);
            }
            check_raw_flags(flags)?;
            return Ok(Loaded::Model);
        }
    }
    let binary_data = fs::read(path)
        .map_err(crate::cli::contract::mark_input_read_error)
        .with_context(|| format!("failed to read binary `{}`", path.display()))?;

    // A universal file holds several architectures, and every later command
    // sees only the one taken here. The inventory is read before slicing so
    // `info` can report what the file carries, not just what was picked.
    let universal = fission_loader::loader::macho::universal_slices(&binary_data);
    let binary_data = match flags.arch.as_deref() {
        Some(arch) => {
            let range = fission_loader::loader::macho::universal_slice_range(&binary_data, arch)
                .ok_or_else(|| {
                    let carried: Vec<&str> =
                        universal.iter().map(|slice| slice.arch.as_str()).collect();
                    if carried.is_empty() {
                        anyhow::anyhow!(
                            "`{}` is not a universal binary; --arch has nothing to choose from",
                            path.display()
                        )
                    } else {
                        anyhow::anyhow!(
                            "`{}` carries {}, not `{arch}`",
                            path.display(),
                            carried.join(", ")
                        )
                    }
                })?;
            binary_data[range].to_vec()
        }
        None => binary_data,
    };

    // An `ar` archive holds object files, not a program: `--member` picks the
    // one every later command sees, exactly as `--arch` picks a slice. A
    // universal static library is an archive per slice; without `--arch` the
    // member comes from the slice the loader would have preferred.
    let archive_bytes = if flags.arch.is_none() && !universal.is_empty() {
        fission_loader::loader::macho::default_universal_slice_range(&binary_data)
            .map(|range| &binary_data[range])
            .filter(|slice| fission_loader::loader::containers::archive::is_archive(slice))
    } else {
        Some(binary_data.as_slice())
            .filter(|bytes| fission_loader::loader::containers::archive::is_archive(bytes))
    };
    let mut archive_member = None;
    // A ZIP or gzip file holds files, not a program: `--member` picks one the
    // way it does in an `ar` archive. Not for a raw image (`--base`), which
    // is whatever bytes the caller says.
    let container_format = (flags.raw_base.is_none() && archive_bytes.is_none())
        .then(|| fission_loader::loader::containers::detect_container(&binary_data).ok())
        .flatten()
        .flatten()
        .filter(|format| fission_loader::loader::containers::members::has_members(*format));
    let binary_data = if let Some(format) = container_format {
        use fission_loader::loader::containers::members;
        let stem = path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "payload".to_string());
        let label = match format {
            fission_loader::loader::containers::ContainerFormat::ZipArchive => "ZIP archive",
            fission_loader::loader::containers::ContainerFormat::WasmComponent => {
                "WebAssembly component"
            }
            fission_loader::loader::containers::ContainerFormat::Cabinet => "cabinet",
            fission_loader::loader::containers::ContainerFormat::CompoundDocument => {
                "compound file"
            }
            fission_loader::loader::containers::ContainerFormat::Xz => "xz file",
            fission_loader::loader::containers::ContainerFormat::SevenZip => "7z archive",
            _ => "gzip file",
        };
        let listed = members::container_members(&binary_data, format, &stem).map_err(|err| {
            anyhow::Error::from(err).context(format!("failed to read {label} `{}`", path.display()))
        })?;
        // A gzip file has one payload: no need to name it.
        let selector = match flags.member.as_deref() {
            Some(selector) => Some(selector.to_string()),
            None if matches!(
                format,
                fission_loader::loader::containers::ContainerFormat::Gzip
                    | fission_loader::loader::containers::ContainerFormat::Xz
            ) =>
            {
                listed.first().map(|member| member.name.clone())
            }
            None => None,
        };
        match selector {
            Some(selector) => {
                let (member, bytes) =
                    members::extract_container_member(&binary_data, format, &stem, &selector)
                        .map_err(|err| member_selection_error(err, &selector, path, "file"))?;
                archive_member = Some(member);
                bytes
            }
            None if archive_listing => {
                return Ok(Loaded::ArchiveListing {
                    container: label,
                    members: listed,
                    universal,
                    size: binary_data.len(),
                });
            }
            None => anyhow::bail!(
                "`{}` is a {label} of files; pick one with --member <NAME> (`fission_cli info {}` lists them)",
                path.display(),
                path.display()
            ),
        }
    } else {
        match (archive_bytes, flags.member.as_deref()) {
            (Some(archive), Some(selector)) => {
                let member = fission_loader::loader::containers::archive::select_archive_member(
                    archive, selector,
                )
                .map_err(|err| member_selection_error(err, selector, path, "archive"))?;
                let bytes = archive[member.range()].to_vec();
                archive_member = Some(member);
                bytes
            }
            (Some(archive), None) if archive_listing => {
                let members = fission_loader::loader::containers::archive::archive_members(archive)
                    .map_err(|err| {
                        anyhow::Error::from(err)
                            .context(format!("failed to read archive `{}`", path.display()))
                    })?
                    .unwrap_or_default();
                return Ok(Loaded::ArchiveListing {
                    container: "ar archive",
                    members,
                    universal,
                    size: archive.len(),
                });
            }
            (Some(_), None) => anyhow::bail!(
                "`{}` is an ar archive of object files; pick one with --member <NAME> (`fission_cli info {}` lists them)",
                path.display(),
                path.display()
            ),
            (None, Some(_)) => anyhow::bail!(
                "`{}` is not an ar archive, ZIP or gzip file; --member has nothing to choose from",
                path.display()
            ),
            (None, None) => binary_data,
        }
    };

    anyhow::ensure!(
        flags.raw_entry.is_none() || flags.raw_base.is_some(),
        ENTRY_NEEDS_BASE
    );

    // A file carrying a packer Fission can undo statically is analysed as the
    // program it carries, not as its unpacking stub. Nothing is executed and
    // the file on disk is never written: the rebuilt image lives in memory,
    // and the loaded binary records where it came from. `patch` edits the
    // file's own bytes, so it always sees them as they are.
    let (binary_data, unpacked_from) = if flags.raw_base.is_none() && unpack {
        crate::cli::unpack::unpack_for_analysis(binary_data, path)
    } else {
        (binary_data, None)
    };
    if require_resources {
        crate::cli::unpack::require_runtime_resources()?;
    }
    let mut binary = match flags.raw_base {
        Some(base) => load_raw_image(
            binary_data.clone(),
            path.to_string_lossy().to_string(),
            base,
            flags.raw_entry,
            flags.language.as_deref(),
        )?,
        None => {
            let path_string = path.to_string_lossy().to_string();
            // Formats that name no processor (Intel HEX, S-record) take the
            // language at load time; every other format ignores it and is
            // relabelled below.
            let explicit_language = match flags.language.as_deref() {
                Some(language_id) => Some(fission_loader::loader::pipeline::ExplicitLanguage {
                    language_id: language_id.to_string(),
                    architecture: language_descriptor(language_id)?,
                    source: CLI_LOAD_LANGUAGE_SOURCE.to_string(),
                }),
                None => None,
            };
            // A directory the user named is a request: one that is not there
            // must fail, not make a name quietly go missing.
            for dir in &flags.library_paths {
                if !dir.is_dir() {
                    return Err(anyhow::Error::from(std::io::Error::new(
                        if dir.exists() {
                            std::io::ErrorKind::InvalidInput
                        } else {
                            std::io::ErrorKind::NotFound
                        },
                        format!(
                            "library path is not an existing directory: {}",
                            dir.display()
                        ),
                    )));
                }
            }
            let loaded = LoadedBinary::from_bytes_with_options(
                binary_data.clone(),
                path_string,
                &fission_loader::loader::pipeline::LoadOptions {
                    language: explicit_language.as_ref(),
                    library_dirs: &flags.library_paths,
                },
            );
            loaded.map_err(|err| {
                let hint = if flags.language.is_some() {
                    " (to read it as a raw image, give --base <ADDR>)"
                } else if err.to_string().contains("LoadSpecNotFound") {
                    " (the file names no processor: give --language, \
                     `fission_cli languages` lists the IDs)"
                } else {
                    ""
                };
                // Context, not a new message: the contract classifier finds
                // the loader's `FissionError` in the chain.
                anyhow::Error::from(err)
                    .context(format!("failed to parse binary `{}`{hint}", path.display()))
            })?
        }
    };

    binary.unpacked_from = unpacked_from.map(std::sync::Arc::new);

    // A raw image and a format that took the language at load time already
    // carry it, with their own provenance; relabelling would overwrite that.
    let language_taken_at_load = binary
        .load_spec()
        .is_some_and(|spec| spec.source == CLI_LOAD_LANGUAGE_SOURCE);
    if let Some(language_id) = flags
        .language
        .as_deref()
        .filter(|_| flags.raw_base.is_none() && !language_taken_at_load)
    {
        apply_language_override(&mut binary, language_id)?;
        if verbose {
            eprintln!("[*] Forced SLEIGH language: {language_id}");
        }
    }

    // Section file offsets index the loaded data. For every container format
    // that is the file (or the universal slice) itself; an Intel HEX or
    // S-record file is decoded into a different image, and the commands
    // that read bytes by file offset must read that image, not the text.
    let loaded_bytes_are_the_file = binary.data.as_slice() == binary_data.as_slice();
    let binary_data = if loaded_bytes_are_the_file {
        binary_data
    } else {
        binary.data.as_slice().to_vec()
    };

    Ok(Loaded::Program(Box::new(LoadedProgram {
        binary,
        binary_data,
        universal,
        archive_member,
        loaded_bytes_are_the_file,
    })))
}
