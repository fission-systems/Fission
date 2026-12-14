//! Change bytes in a binary and write the result somewhere else.
//!
//! The loader has had `patch_bytes_va` and `save_as` all along with nothing
//! calling them. What was missing is the part that makes patching safe to
//! offer: showing the change before it is written, refusing a target the file
//! does not actually back, and never touching the input.

use crate::cli::output::escape_for_terminal;
use fission_loader::loader::{LoadedBinary, SectionInfo};
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

/// What to change, and whether to write it anywhere.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PatchRequest {
    /// Virtual address of the first byte to change.
    pub address: u64,
    /// Replacement bytes as hex, e.g. `31 c0 c3`.
    pub bytes: Option<String>,
    /// Replace this many bytes with the architecture's NOP instead.
    pub nop: Option<usize>,
    /// Where to write the result. Without one this only reports the change.
    pub output: Option<std::path::PathBuf>,
    /// Allow writing over a file that already exists.
    pub force: bool,
}

/// `loaded_bytes_are_the_file` is false when the loader decoded the file into
/// a different image (Intel HEX, S-record) or loaded one member of an `ar`
/// archive. A patch writes the loaded bytes
/// out as the new file, so it would hand back a flat image in place of the
/// text format, and the offsets it reports would not be the file's.
pub(super) fn run_patch(
    binary: &mut LoadedBinary,
    request: &PatchRequest,
    loaded_bytes_are_the_file: bool,
    json: bool,
) -> io::Result<()> {
    let outcome = if loaded_bytes_are_the_file {
        patch_binary(binary, request, json)
    } else {
        Err(not_the_file(binary))
    };
    // Under `--json` a caller parses stdout, and every refusal here is an
    // ordinary result -- an address in a .bss, an output that already exists.
    // Reporting those only on stderr leaves the parser with nothing to read,
    // which is how `hex` already handles the same situation.
    if let (true, Err(error)) = (json, &outcome) {
        let mut stdout = io::stdout().lock();
        writeln!(
            stdout,
            "{}",
            serde_json::json!({ "error": error.to_string() })
        )?;
    }
    outcome
}

/// Why a binary whose loaded bytes are not the file's cannot be patched.
pub(crate) fn not_the_file(binary: &LoadedBinary) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "patch writes the loaded bytes back as the file, and this {} input was decoded \
             into a different image or taken out of an archive; patching it would not keep \
             its format",
            binary.format
        ),
    )
}

/// A patch resolved against the file: where its bytes go, what they
/// replace and what replaces them. Nothing is changed yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PlannedPatch {
    pub file_offset: usize,
    pub before: Vec<u8>,
    pub after: Vec<u8>,
}

fn patch_binary(binary: &mut LoadedBinary, request: &PatchRequest, json: bool) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    let PlannedPatch {
        file_offset: offset,
        before,
        after: patch,
    } = plan_patch(binary, request)?;

    let output = match &request.output {
        None => {
            report(&mut stdout, request, offset, &before, &patch, json, None)?;
            return Ok(());
        }
        Some(output) => output,
    };

    // Never the input. A patch is not reversible from the result, and the
    // original is the only copy of what the bytes used to be.
    if same_file(output, Path::new(&binary.path)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--output is the input binary; write the patched copy somewhere else",
        ));
    }
    if output.symlink_metadata().is_ok() && !request.force {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} exists; pass --force to overwrite", output.display()),
        ));
    }

    let data_slice = binary.data.as_slice();
    if offset
        .checked_add(patch.len())
        .is_none_or(|end| end > data_slice.len())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the patch runs past the end of the file",
        ));
    }

    let mut staged = data_slice.to_vec();
    staged[offset..offset + patch.len()].copy_from_slice(&patch);
    write_atomically(output, staged.as_slice(), request.force)?;
    binary.patch_bytes(offset as u64, &patch);

    report(
        &mut stdout,
        request,
        offset,
        &before,
        &patch,
        json,
        Some(output),
    )?;
    Ok(())
}

/// Resolve `request` against `binary`'s file bytes without changing them:
/// the length, the section that stores the address, the replacement bytes
/// (the architecture's NOP for `nop`) and the bytes they replace. Every
/// refusal of `fission_cli patch` that does not concern `--output` is made
/// here, so a caller that patches in memory refuses what the command does.
pub(crate) fn plan_patch(
    binary: &LoadedBinary,
    request: &PatchRequest,
) -> io::Result<PlannedPatch> {
    // How long the patch is, before there is a patch. `--nop N` takes N from
    // the command line and would otherwise size an allocation with it: asking
    // for forty billion NOPs spent four seconds and 2.9GB to reach a bounds
    // check it was always going to fail, and asking for `usize::MAX` of them
    // aborted on capacity overflow before reaching one at all. The length is
    // all the bounds check needs, so it runs first and the bytes are built
    // only once the section has room for them.
    let length = match (&request.bytes, request.nop) {
        (Some(spec), _) => parse_patch_bytes(spec)?.len(),
        (None, Some(count)) => count,
        (None, None) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "nothing to write: pass --bytes <HEX> or --nop <N>",
            ));
        }
    };
    if length == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the patch is empty",
        ));
    }
    let file_offset = file_offset_for(&binary.sections, request.address, length)?;

    let after = match &request.bytes {
        Some(spec) => parse_patch_bytes(spec)?,
        None => nop_fill(binary.sleigh_language_id().unwrap_or_default(), length)?,
    };

    let before = binary
        .get_bytes_at_offset(file_offset as u64, after.len())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("0x{:x} runs past the end of the file", request.address),
            )
        })?;
    Ok(PlannedPatch {
        file_offset,
        before,
        after,
    })
}

/// The file offset that actually stores `address`, or an error saying why not.
///
/// `va_to_file_offset` maps any address inside a section's *virtual* extent,
/// and a `.bss` has virtual bytes but no file bytes -- its `file_offset` is
/// zero, so an address in it maps to the start of the file. Patching there
/// would quietly rewrite the PE header instead of failing.
fn file_offset_for(sections: &[SectionInfo], address: u64, length: usize) -> io::Result<usize> {
    let Some(section) = containing_section(sections, address) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("0x{address:x} is not inside any section"),
        ));
    };
    if section.file_size == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "0x{address:x} is in {}, which occupies no space in the file -- there are no bytes there to change",
                escape_for_terminal(&section.name)
            ),
        ));
    }
    let delta = address - section.virtual_address;
    // Saturating, because `length` comes from `--nop N` and N is whatever was
    // typed: a plain add overflows and panics long before the comparison.
    if delta.saturating_add(length as u64) > stored_size(section) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{} bytes at 0x{address:x} run past the end of {} in the file",
                length,
                escape_for_terminal(&section.name)
            ),
        ));
    }
    Ok((section.file_offset + delta) as usize)
}

static PATCH_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Write `data` to `path` by way of an exclusively created neighbouring temporary file.
///
/// Writing to the path directly follows a hard link back to its inode, so an
/// `--output` that is a hard link to the input rewrites the input in place --
/// the one file this command must never touch. `canonicalize` cannot see it:
/// the two paths are genuinely different and both real. Staging into a private,
/// exclusively opened temp file (`create_new(true)` + `0o600` on Unix), syncing
/// bytes to disk, and publishing via `hard_link` (when `!force`, for TOCTOU-free
/// no-clobber) or `rename` (when `force`) guarantees atomic replacement and
/// breaks pre-existing symlinks/hard links without mutating their targets.
fn write_atomically(path: &Path, data: &[u8], force: bool) -> io::Result<()> {
    write_atomically_with(path, data, force, |from, to| std::fs::hard_link(from, to))
}

/// [`write_atomically`] with the hard-link primitive injected, so the
/// link-less-filesystem fallback can be exercised without such a filesystem.
fn write_atomically_with(
    path: &Path,
    data: &[u8],
    force: bool,
    link: impl Fn(&Path, &Path) -> io::Result<()>,
) -> io::Result<()> {
    let parent_dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let pid = std::process::id();

    let mut staged = None;
    for _ in 0..64 {
        let seq = PATCH_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent_dir.join(format!(".{name}.fission-patch.{pid}.{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(file) => {
                staged = Some((candidate, file));
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!("failed to write {}: {e}", path.display()),
                ));
            }
        }
    }

    let (temporary, mut file) = staged.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "failed to create temporary file for {}: too many collisions",
                path.display()
            ),
        )
    })?;

    let cleanup = |error: io::Error| {
        let _ = std::fs::remove_file(&temporary);
        error
    };

    if let Err(e) = file.write_all(data).and_then(|()| file.sync_all()) {
        drop(file);
        return Err(cleanup(io::Error::new(
            e.kind(),
            format!("failed to write {}: {e}", path.display()),
        )));
    }
    drop(file);

    if !force {
        match link(&temporary, path) {
            Ok(()) => {
                let _ = std::fs::remove_file(&temporary);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                return Err(cleanup(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{} exists; pass --force to overwrite", path.display()),
                )));
            }
            // Filesystems without hard links (vfat, exFAT, some FUSE mounts)
            // fail the call with EPERM, ENOSYS, ERROR_INVALID_FUNCTION, ...
            // Publish without links: `create_new` (O_EXCL) is still an atomic
            // no-clobber check, so an existing destination is never replaced.
            Err(_) => {
                copy_no_clobber(path, data).map_err(|e| {
                    cleanup(if e.kind() == io::ErrorKind::AlreadyExists {
                        io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            format!("{} exists; pass --force to overwrite", path.display()),
                        )
                    } else {
                        io::Error::new(e.kind(), format!("failed to write {}: {e}", path.display()))
                    })
                })?;
                let _ = std::fs::remove_file(&temporary);
            }
        }
    } else {
        std::fs::rename(&temporary, path).map_err(|e| {
            cleanup(io::Error::new(
                e.kind(),
                format!("failed to write {}: {e}", path.display()),
            ))
        })?;
    }

    #[cfg(unix)]
    {
        if let Ok(dir) = std::fs::File::open(parent_dir) {
            let _ = dir.sync_all();
        }
    }

    Ok(())
}

/// Link-free no-clobber publish: exclusively create `path`, write `data`, fsync.
///
/// On a failed write the half-written destination is removed again; it was
/// created by this call (`create_new`), so it is ours to remove.
fn copy_no_clobber(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    if let Err(e) = file.write_all(data).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    Ok(())
}

/// Whether a section is loaded into memory at all.
///
/// An ELF's `.debug_*`, `.symtab`, and `.comment` are in the file but never
/// mapped, and every one of them reports a virtual address of zero -- so they
/// all claim the same low addresses, and a number that is not an address at
/// all lands in whichever happens to come first. They carry no permissions,
/// which is what actually distinguishes them.
fn is_mapped(section: &SectionInfo) -> bool {
    section.is_readable || section.is_writable || section.is_executable
}

/// How many of a section's bytes the file actually stores.
///
/// The file range is padded up to the file alignment, so it is usually larger
/// than the content; the virtual extent is the content. Neither alone is the
/// answer -- the smaller of the two is.
fn stored_size(section: &SectionInfo) -> u64 {
    match section.virtual_size {
        0 => section.file_size,
        virtual_size => virtual_size.min(section.file_size),
    }
}

/// The section `address` is mapped into.
///
/// Containment goes by the *virtual* extent, because that is what an address
/// means. A section's file range is usually larger -- padded up to the file
/// alignment -- and an address past the virtual size is in that padding: it
/// exists in the file but is never loaded, so writing there changes nothing
/// that runs. Bounding containment by the virtual size rejects it here rather
/// than reporting a patch that has no effect.
fn containing_section(sections: &[SectionInfo], address: u64) -> Option<&SectionInfo> {
    sections
        .iter()
        .filter(|section| is_mapped(section))
        .find(|section| {
            let extent = match section.virtual_size {
                0 => section.file_size,
                virtual_size => virtual_size,
            };
            section
                .virtual_address
                .checked_add(extent)
                .is_some_and(|end| (section.virtual_address..end).contains(&address))
        })
}

/// `01 02 0a`.
pub(crate) fn spaced_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The fields of `patch --json` that describe the change itself:
/// `address`, `file_offset`, `before` and `after`.
pub(crate) fn patch_json(
    address: u64,
    offset: usize,
    before: &[u8],
    after: &[u8],
) -> serde_json::Value {
    serde_json::json!({
        "address": format!("0x{address:x}"),
        "file_offset": format!("0x{offset:x}"),
        "before": spaced_hex(before),
        "after": spaced_hex(after),
    })
}

fn report(
    stdout: &mut io::StdoutLock<'_>,
    request: &PatchRequest,
    offset: usize,
    before: &[u8],
    after: &[u8],
    json: bool,
    written: Option<&Path>,
) -> io::Result<()> {
    let hex = spaced_hex;
    if json {
        let mut value = patch_json(request.address, offset, before, after);
        value["written"] = serde_json::json!(written.map(|path| path.display().to_string()));
        writeln!(stdout, "{value}")?;
        return Ok(());
    }
    writeln!(
        stdout,
        "0x{:x} (file offset 0x{offset:x}), {} bytes:",
        request.address,
        after.len()
    )?;
    writeln!(stdout, "  before  {}", hex(before))?;
    writeln!(stdout, "  after   {}", hex(after))?;
    match written {
        Some(path) => {
            let display_path = path.display().to_string();
            writeln!(stdout, "written to {}", escape_for_terminal(&display_path))?
        }
        None => writeln!(
            stdout,
            "nothing written -- pass --output <FILE> to write the patched copy"
        )?,
    }
    Ok(())
}

/// Whether two paths name the same file, checking filesystem inode identity
/// (detecting hard links and symlinks), canonical paths, and textual equality.
fn same_file(left: &Path, right: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(l), Ok(r)) = (std::fs::metadata(left), std::fs::metadata(right))
            && (l.dev(), l.ino()) == (r.dev(), r.ino())
        {
            return true;
        }
    }
    match (left.canonicalize(), right.canonicalize()) {
        (Ok(left), Ok(right)) => left == right,
        // An output that does not exist yet cannot be canonicalised, and is
        // therefore not the input, which does.
        _ => left == right,
    }
}

/// Parse `90 90` or `9090` into bytes. No wildcards: you cannot write one.
fn parse_patch_bytes(spec: &str) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    for token in spec.split_whitespace() {
        // Non-hex is rejected whole, by the token the operator actually typed.
        // Splitting first and reporting the fragment names nothing useful: a
        // four-byte character lands astride a `chunks(2)` boundary, and both
        // halves are invalid UTF-8, so `--bytes 🔥` complained about ``.
        if let Some(bad) = token.chars().find(|c| !c.is_ascii_hexdigit()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("`{token}` is not hex: `{bad}` is not a hex digit"),
            ));
        }
        if token.len() % 2 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("`{token}` has an odd number of hex digits"),
            ));
        }
        for pair in token.as_bytes().chunks(2) {
            let text = std::str::from_utf8(pair).unwrap_or_default();
            bytes.push(u8::from_str_radix(text, 16).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("`{text}` is not a hex byte"),
                )
            })?);
        }
    }
    if bytes.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the patch is empty",
        ));
    }
    Ok(bytes)
}

/// The instruction this architecture uses to do nothing, repeated.
///
/// Filling with `0x90` on AArch64 would be `0x90` as a byte, not a NOP -- the
/// point of the flag is to leave something that runs.
fn nop_fill(language: &str, count: usize) -> io::Result<Vec<u8>> {
    let lang = language.to_ascii_lowercase();
    if lang.starts_with("x86:") {
        return Ok(vec![0x90; count]);
    }
    if lang.starts_with("aarch64:") {
        if count % 4 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("--nop {count} is not a multiple of 4; AArch64 instructions are 4 bytes"),
            ));
        }
        let nop: [u8; 4] = if lang.contains(":be:") {
            [0xd5, 0x03, 0x20, 0x1f]
        } else {
            [0x1f, 0x20, 0x03, 0xd5]
        };
        return Ok(nop.iter().copied().cycle().take(count).collect());
    }
    if lang.starts_with("mips:") {
        if count % 4 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("--nop {count} is not a multiple of 4; MIPS instructions are 4 bytes"),
            ));
        }
        // MIPS `nop` is `sll $zero, $zero, 0` -> 0x00000000 in both endiannesses.
        return Ok(vec![0x00; count]);
    }
    if lang.starts_with("powerpc:") || lang.starts_with("ppc:") {
        if count % 4 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("--nop {count} is not a multiple of 4; PowerPC instructions are 4 bytes"),
            ));
        }
        // PowerPC `nop` is `ori 0, 0, 0` -> 0x60000000.
        let nop: [u8; 4] = if lang.contains(":le:") {
            [0x00, 0x00, 0x00, 0x60]
        } else {
            [0x60, 0x00, 0x00, 0x00]
        };
        return Ok(nop.iter().copied().cycle().take(count).collect());
    }
    if lang.starts_with("riscv:") {
        if count % 4 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("--nop {count} is not a multiple of 4; RISC-V instructions are 4 bytes"),
            ));
        }
        // RISC-V `nop` is `addi x0, x0, 0` -> 0x00000013.
        let nop: [u8; 4] = if lang.contains(":be:") {
            [0x00, 0x00, 0x00, 0x13]
        } else {
            [0x13, 0x00, 0x00, 0x00]
        };
        return Ok(nop.iter().copied().cycle().take(count).collect());
    }
    if lang.starts_with("sparc:") {
        if count % 4 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("--nop {count} is not a multiple of 4; SPARC instructions are 4 bytes"),
            ));
        }
        // SPARC `nop` is `sethi 0, %g0` -> 0x01000000.
        let nop: [u8; 4] = if lang.contains(":le:") {
            [0x00, 0x00, 0x00, 0x01]
        } else {
            [0x01, 0x00, 0x00, 0x00]
        };
        return Ok(nop.iter().copied().cycle().take(count).collect());
    }
    // 32-bit ARM is deliberately not here. Which NOP is correct depends on
    // whether the address is ARM or Thumb code, the language id does not say,
    // and the two are different widths -- guessing writes a four-byte NOP over
    // two Thumb instructions, or leaves half of one behind. Naming both
    // encodings lets the operator pick the one they know applies.
    if lang.starts_with("arm:") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "`{language}` does not say whether the address is ARM or Thumb code, and their \
                 NOPs are different widths; pass --bytes \"00 f0 20 e3\" for ARM or \
                 --bytes \"00 bf\" for Thumb (little-endian)"
            ),
        ));
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("no NOP encoding known for `{language}`; pass --bytes instead"),
    ))
}

#[cfg(test)]
mod tests {
    use super::{
        file_offset_for, nop_fill, parse_patch_bytes, same_file, write_atomically,
        write_atomically_with,
    };
    use fission_loader::loader::SectionInfo;
    use std::io;
    use std::path::Path;

    /// `.text` holds 119 bytes of content in a 512-byte file slot; `.bss` is
    /// 2928 bytes that the file does not store at all. Both shapes are taken
    /// from real fixtures in this repo.
    fn sections() -> Vec<SectionInfo> {
        vec![
            SectionInfo {
                name: ".text".into(),
                virtual_address: 0x140001000,
                virtual_size: 119,
                file_offset: 0x400,
                file_size: 512,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            },
            SectionInfo {
                name: ".bss".into(),
                virtual_address: 0x14000d000,
                virtual_size: 2928,
                file_offset: 0,
                file_size: 0,
                is_executable: false,
                is_readable: true,
                is_writable: true,
            },
        ]
    }

    #[test]
    fn a_bss_address_does_not_resolve_to_the_start_of_the_file() {
        // `va_to_file_offset` answers `0 + 0x10` here, which is inside the PE
        // header -- so patching a .bss address through the loader's own API
        // rewrites the header instead of failing. That is the whole reason
        // this command resolves offsets itself.
        let error = file_offset_for(&sections(), 0x14000d010, 4)
            .expect_err("a section the file does not store has nothing to patch");
        let message = error.to_string();
        assert!(message.contains(".bss"), "{message}");
        assert!(!message.contains("0x10"), "{message}");
    }

    #[test]
    fn an_address_resolves_to_its_own_section_not_the_file_start() {
        assert_eq!(
            file_offset_for(&sections(), 0x140001010, 4).expect("mapped"),
            0x410
        );
    }

    #[test]
    fn a_patch_stops_at_the_end_of_the_content_not_the_file_slot() {
        // 0x140001074 + 4 reaches 120, one past .text's 119 bytes of content.
        // The file slot is 512 bytes, so a bound taken from `file_size` alone
        // would accept this and write into alignment padding that never loads.
        assert!(file_offset_for(&sections(), 0x140001074, 4).is_err());
        assert!(file_offset_for(&sections(), 0x140001073, 4).is_ok());
        // And an address wholly inside that padding is not an address at all.
        assert!(file_offset_for(&sections(), 0x140001100, 4).is_err());
    }

    #[test]
    fn an_unmapped_address_is_refused_rather_than_guessed_at() {
        assert!(file_offset_for(&sections(), 0x140009000, 1).is_err());
    }

    #[test]
    fn a_section_that_is_never_loaded_does_not_claim_low_addresses() {
        // An ELF's non-alloc sections all report a virtual address of zero,
        // so without the permission check a number like 0x50 -- not an
        // address at all -- resolves into whichever of them comes first and
        // reports a patchable byte inside the debug info.
        let mut sections = sections();
        sections.insert(
            0,
            SectionInfo {
                name: ".debug_loc".into(),
                virtual_address: 0,
                virtual_size: 127,
                file_offset: 0x5f8,
                file_size: 127,
                is_executable: false,
                is_readable: false,
                is_writable: false,
            },
        );
        assert!(file_offset_for(&sections, 0x50, 1).is_err());
    }

    #[test]
    fn a_nop_is_the_architecture_s_nop() {
        assert_eq!(
            nop_fill("x86:LE:64:default", 3).expect("x86"),
            vec![0x90; 3]
        );
        // Filling AArch64 with 0x90 would leave data, not an instruction.
        assert_eq!(
            nop_fill("AARCH64:LE:64:v8A", 8).expect("aarch64"),
            vec![0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5]
        );
        assert_eq!(
            nop_fill("AARCH64:BE:64:v8A", 4).expect("aarch64 be"),
            vec![0xd5, 0x03, 0x20, 0x1f]
        );
        // A count that cannot be whole instructions would leave a fragment.
        assert!(nop_fill("AARCH64:LE:64:v8A", 6).is_err());
        // MIPS uses 0x00000000 (sll $zero, $zero, 0) in both BE and LE.
        assert_eq!(
            nop_fill("MIPS:BE:32:default", 4).expect("mips be"),
            vec![0x00, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            nop_fill("MIPS:LE:32:default", 4).expect("mips le"),
            vec![0x00, 0x00, 0x00, 0x00]
        );
        // PowerPC uses 0x60000000 (ori 0, 0, 0).
        assert_eq!(
            nop_fill("PowerPC:BE:32:default", 4).expect("powerpc be"),
            vec![0x60, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            nop_fill("PowerPC:LE:64:default", 4).expect("powerpc le"),
            vec![0x00, 0x00, 0x00, 0x60]
        );
        // RISC-V uses 0x00000013 (addi x0, x0, 0).
        assert_eq!(
            nop_fill("RISCV:LE:64:default", 4).expect("riscv le"),
            vec![0x13, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            nop_fill("RISCV:BE:32:default", 4).expect("riscv be"),
            vec![0x00, 0x00, 0x00, 0x13]
        );
        // SPARC uses 0x01000000 (sethi 0, %g0).
        assert_eq!(
            nop_fill("sparc:BE:32:default", 4).expect("sparc be"),
            vec![0x01, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            nop_fill("sparc:LE:64:default", 4).expect("sparc le"),
            vec![0x00, 0x00, 0x00, 0x01]
        );
        // Unknown or unsupported architecture.
        assert!(nop_fill("UnknownArch:32:default", 4).is_err());
        // 32-bit ARM is refused on purpose: ARM and Thumb NOPs are different
        // widths and the language id does not say which the address holds.
        // The refusal has to name both, or it is just a dead end.
        let message = nop_fill("ARM:LE:32:v8", 4)
            .expect_err("ARM/Thumb is ambiguous")
            .to_string();
        assert!(message.contains("00 f0 20 e3"), "{message}");
        assert!(message.contains("00 bf"), "{message}");
    }

    #[test]
    fn a_huge_length_is_refused_rather_than_overflowing() {
        // `--nop N` takes N straight from the command line, and the bound is
        // checked on the length alone so that N never sizes an allocation:
        // forty billion NOPs used to spend 2.9GB reaching a check they were
        // always going to fail. `usize::MAX` reaches the check itself, where
        // a plain `delta + length` overflows and panics.
        assert!(file_offset_for(&sections(), 0x140001010, 40_000_000_000).is_err());
        // The address must be past the section start, or `delta` is zero and
        // `0 + usize::MAX` is simply `usize::MAX` -- no overflow, and the
        // guard this pins goes untested.
        assert!(file_offset_for(&sections(), 0x140001010, usize::MAX).is_err());
    }

    #[test]
    fn a_bad_byte_is_named_by_the_token_that_was_typed() {
        // A four-byte character straddles a `chunks(2)` boundary and leaves
        // two invalid-UTF-8 halves, so reporting the fragment named nothing:
        // `--bytes 🔥` used to complain about ``.
        let message = parse_patch_bytes("🔥")
            .expect_err("an emoji is not hex")
            .to_string();
        assert!(message.contains('🔥'), "{message}");
    }

    #[test]
    fn a_patch_is_hex_bytes_with_no_wildcards() {
        assert_eq!(
            parse_patch_bytes("90 90").expect("parses"),
            vec![0x90, 0x90]
        );
        assert_eq!(parse_patch_bytes("9090").expect("parses"), vec![0x90, 0x90]);
        // `search` accepts `??`; a patch cannot -- there is no byte to write.
        assert!(parse_patch_bytes("90 ??").is_err());
        assert!(parse_patch_bytes("9 0").is_err());
        assert!(parse_patch_bytes("  ").is_err());
        // `0x90` is one byte written the other way round, not two.
        assert!(parse_patch_bytes("0x90").is_err());
    }

    #[test]
    fn a_path_is_only_the_same_file_as_itself() {
        assert!(same_file(Path::new("/tmp"), Path::new("/tmp")));
        assert!(!same_file(Path::new("/tmp"), Path::new("/usr")));
    }

    #[cfg(unix)]
    #[test]
    fn same_file_detects_hard_links_and_symlinks() {
        let dir = fission_util::tempdir::tempdir().expect("tempdir");
        let original = dir.path().join("input.bin");
        std::fs::write(&original, b"original").expect("write original");

        let hardlink = dir.path().join("hardlink.bin");
        std::fs::hard_link(&original, &hardlink).expect("hard link");
        assert!(same_file(&original, &hardlink));

        let symlink = dir.path().join("symlink.bin");
        std::os::unix::fs::symlink(&original, &symlink).expect("symlink");
        assert!(same_file(&original, &symlink));
    }

    #[test]
    fn write_atomically_enforces_no_clobber_for_existing_file_and_dangling_symlink() {
        let dir = fission_util::tempdir::tempdir().expect("tempdir");
        let existing = dir.path().join("existing.bin");
        std::fs::write(&existing, b"keep-me").expect("write existing");

        let err = write_atomically(&existing, b"overwrite", false)
            .expect_err("must refuse existing file without force");
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&existing).expect("read existing"), b"keep-me");

        #[cfg(unix)]
        {
            let dangling = dir.path().join("dangling.bin");
            let missing_target = dir.path().join("never_created.bin");
            std::os::unix::fs::symlink(&missing_target, &dangling).expect("dangling symlink");

            let err = write_atomically(&dangling, b"overwrite", false)
                .expect_err("must refuse dangling symlink without force");
            assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
            assert!(!missing_target.exists());
        }

        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .expect("read dir")
            .filter_map(|entry| entry.ok())
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .contains(".fission-patch.")
            })
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
    }

    #[test]
    fn write_atomically_falls_back_when_hard_links_are_unsupported() {
        let dir = fission_util::tempdir::tempdir().expect("tempdir");
        let no_links = |_: &std::path::Path, _: &std::path::Path| {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        };

        let fresh = dir.path().join("fresh.bin");
        write_atomically_with(&fresh, b"payload", false, no_links).expect("fallback publish");
        assert_eq!(std::fs::read(&fresh).expect("read"), b"payload");

        let existing = dir.path().join("existing.bin");
        std::fs::write(&existing, b"keep-me").expect("write existing");
        let err = write_atomically_with(&existing, b"overwrite", false, no_links)
            .expect_err("fallback must not clobber");
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&existing).expect("read"), b"keep-me");

        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .expect("read dir")
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".fission-patch."))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
    }

    #[test]
    fn write_atomically_force_replaces_without_following_hard_link_and_sets_private_mode() {
        let dir = fission_util::tempdir::tempdir().expect("tempdir");
        let fresh = dir.path().join("fresh.bin");
        write_atomically(&fresh, b"secret-bytes", false).expect("initial atomic write");
        assert_eq!(std::fs::read(&fresh).expect("read fresh"), b"secret-bytes");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&fresh)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);

            let sibling = dir.path().join("sibling.bin");
            std::fs::hard_link(&fresh, &sibling).expect("hard link sibling");
            write_atomically(&fresh, b"replaced", true).expect("force replace");
            assert_eq!(std::fs::read(&fresh).expect("read replaced"), b"replaced");
            assert_eq!(
                std::fs::read(&sibling).expect("read sibling"),
                b"secret-bytes"
            );
        }

        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .expect("read dir")
            .filter_map(|entry| entry.ok())
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .contains(".fission-patch.")
            })
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
    }
}
