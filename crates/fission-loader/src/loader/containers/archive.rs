//! Unix `ar` archives: static libraries (`.a`), Rust `.rlib`s and MSVC/MinGW
//! import libraries (`.lib`, `.dll.a`).
//!
//! An archive is a container of object files, not a program, so it is never
//! loaded as a whole. This module enumerates the members and hands back the
//! byte range of one of them; the caller loads that range through
//! [`LoaderPipeline`](crate::loader::pipeline::LoaderPipeline) like any other
//! file, so a member is parsed by the same ELF/COFF/Mach-O object loaders a
//! loose `.o` is.
//!
//! Layout: the 8-byte magic `!<arch>\n`, then members, each a 60-byte header
//! (`name[16] date[12] uid[6] gid[6] mode[8] size[10] "`\n"`) followed by
//! `size` bytes of data padded to an even offset. Three naming conventions
//! share that header:
//!
//! * GNU/System V: `name/`, long names as `/<offset>` into the `//` member
//!   (entries end in `/\n`), symbol index `/` or `/SYM64/`.
//! * COFF (MSVC `lib.exe`, LLVM `llvm-lib`): as GNU, but `//` entries end in
//!   NUL; two `/` linker members, plus `/<ECSYMBOLS>/` and `/<HYBRIDMAP>/`
//!   on ARM64EC.
//! * BSD/Darwin: `#1/<n>`, the name being the first `n` bytes of the data;
//!   symbol index `__.SYMDEF` and its `SORTED` / `_64` variants.

use crate::loader::model::{model_format_of_bytes, model_member_refusal};
use crate::loader::pipeline::{LoaderPipeline, LoaderRoute};
use crate::prelude::*;
use std::ops::Range;

pub const ARCHIVE_MAGIC: &[u8; 8] = b"!<arch>\n";
/// GNU thin archive: members are paths to other files, not bytes in this one.
pub const THIN_ARCHIVE_MAGIC: &[u8; 8] = b"!<thin>\n";

const MEMBER_HEADER_LEN: usize = 60;
const MEMBER_HEADER_END: &[u8; 2] = b"`\n";

/// What one archive member holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArchiveMemberKind {
    /// The archive's symbol index (`/`, `/SYM64/`, `__.SYMDEF*`, ARM64EC maps).
    SymbolIndex,
    /// The GNU/COFF long-name table (`//`).
    LongNames,
    /// Bytes the loader pipeline routes to an object or image loader; the
    /// string is the routed format (`ELF`, `COFF`, `Mach-O`, ...).
    Object(String),
    /// A COFF short import object: one DLL import, no code or sections.
    ShortImport { symbol: String, dll: String },
    /// Anything else: LLVM bitcode, Rust metadata, Go objects, WebAssembly,
    /// a nested archive. The string names it as far as it is recognised.
    Other(String),
}

impl ArchiveMemberKind {
    pub fn label(&self) -> &str {
        match self {
            Self::SymbolIndex => "symbol_index",
            Self::LongNames => "long_names",
            Self::Object(_) => "object",
            Self::ShortImport { .. } => "short_import",
            Self::Other(_) => "other",
        }
    }
}

/// One member: its name, where its data lies in the archive, and what it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveMember {
    pub name: String,
    /// Offset of the member's data (after the header and, for BSD names, the
    /// name bytes) from the start of the archive.
    pub offset: usize,
    pub size: usize,
    pub kind: ArchiveMemberKind,
}

impl ArchiveMember {
    pub fn range(&self) -> Range<usize> {
        self.offset..self.offset + self.size
    }

    /// Whether this member can be handed to the loader on its own.
    pub fn is_loadable(&self) -> bool {
        matches!(self.kind, ArchiveMemberKind::Object(_))
    }
}

/// Whether `bytes` begin with the `ar` magic (regular, not thin).
pub fn is_archive(bytes: &[u8]) -> bool {
    bytes.starts_with(ARCHIVE_MAGIC)
}

/// Every member of the archive, in file order, the symbol index and long-name
/// table included.
///
/// `Ok(None)` for bytes that are not an archive. A member header that is
/// malformed or runs past the end of the file is a `MalformedHeader` error:
/// the members after it cannot be found without trusting a size that has
/// already been shown to be wrong.
pub fn archive_members(bytes: &[u8]) -> Result<Option<Vec<ArchiveMember>>> {
    if !is_archive(bytes) {
        return Ok(None);
    }
    let mut members = Vec::new();
    let mut long_names: Option<Range<usize>> = None;
    let mut offset = ARCHIVE_MAGIC.len();
    while offset < bytes.len() {
        // Trailing padding: some writers end the file with a lone `\n`.
        if bytes.len() - offset < MEMBER_HEADER_LEN {
            if bytes[offset..].iter().all(|b| *b == b'\n') {
                break;
            }
            return Err(malformed(offset, "member header is truncated"));
        }
        let header = &bytes[offset..offset + MEMBER_HEADER_LEN];
        if &header[58..60] != MEMBER_HEADER_END {
            return Err(malformed(offset, "member header does not end in \"`\\n\""));
        }
        let size = parse_decimal(&header[48..58])
            .ok_or_else(|| malformed(offset, "member size is not a decimal number"))?;
        let data_start = offset + MEMBER_HEADER_LEN;
        let data_end = data_start
            .checked_add(size)
            .filter(|end| *end <= bytes.len())
            .ok_or_else(|| malformed(offset, "member data runs past the end of the file"))?;
        let raw_name = trim_field(&header[0..16]);

        let (name, data) = if let Some(len) = raw_name.strip_prefix(b"#1/") {
            // BSD: the name is stored in front of the data.
            let len = parse_decimal(len)
                .filter(|len| *len <= size)
                .ok_or_else(|| malformed(offset, "BSD member name length is invalid"))?;
            let stored = &bytes[data_start..data_start + len];
            let stored = &stored[..stored.iter().position(|b| *b == 0).unwrap_or(len)];
            (lossy(stored), data_start + len..data_end)
        } else if raw_name == b"//" {
            long_names = Some(data_start..data_end);
            ("//".to_string(), data_start..data_end)
        } else if let Some(index) = raw_name
            .strip_prefix(b"/")
            .filter(|rest| !rest.is_empty() && rest.iter().all(u8::is_ascii_digit))
        {
            let table = long_names
                .clone()
                .ok_or_else(|| malformed(offset, "long member name without a `//` table"))?;
            let at = parse_decimal(index)
                .and_then(|at| table.start.checked_add(at))
                .filter(|at| *at < table.end)
                .ok_or_else(|| malformed(offset, "long member name offset is out of range"))?;
            let entry = &bytes[at..table.end];
            // GNU ends an entry with "/\n", COFF with NUL.
            let end = entry
                .iter()
                .position(|b| *b == b'\n' || *b == 0)
                .unwrap_or(entry.len());
            let entry = &entry[..end];
            (
                lossy(entry.strip_suffix(b"/").unwrap_or(entry)),
                data_start..data_end,
            )
        } else if raw_name == b"/" || raw_name == b"/SYM64/" || raw_name.starts_with(b"/<") {
            (lossy(raw_name), data_start..data_end)
        } else {
            (
                lossy(raw_name.strip_suffix(b"/").unwrap_or(raw_name)),
                data_start..data_end,
            )
        };

        let kind = classify_member(&name, &bytes[data.clone()]);
        members.push(ArchiveMember {
            name,
            offset: data.start,
            size: data.end - data.start,
            kind,
        });

        offset = data_end + (data_end & 1);
    }
    Ok(Some(members))
}

/// The member `selector` names, ready to load.
///
/// `selector` is a member name. Archives may hold several members with the
/// same name (two `util.o`s from different directories); `name@N` picks the
/// N-th of them, counting from 1, and a bare name that is not unique is an
/// error rather than a guess. A member that is not an object (a short import,
/// bitcode, the symbol index) is refused with what it is.
pub fn select_archive_member(bytes: &[u8], selector: &str) -> Result<ArchiveMember> {
    let members = archive_members(bytes)?
        .ok_or_else(|| err!(loader, "UnsupportedFormat: not an ar archive"))?;
    let named = |name: &str| -> Vec<&ArchiveMember> {
        members
            .iter()
            .filter(|member| {
                member.name == name
                    && !matches!(
                        member.kind,
                        ArchiveMemberKind::SymbolIndex | ArchiveMemberKind::LongNames
                    )
            })
            .collect()
    };

    let mut matches = named(selector);
    if matches.is_empty() {
        if let Some((name, nth)) = selector.rsplit_once('@')
            && let Ok(nth) = nth.parse::<usize>()
        {
            let same_name = named(name);
            if nth >= 1 && nth <= same_name.len() {
                matches = vec![same_name[nth - 1]];
            }
        }
    }
    let member = match matches.as_slice() {
        [] => {
            return Err(err!(loader, "archive has no member named `{selector}`"));
        }
        [member] => *member,
        several => {
            return Err(err!(
                loader,
                "archive has {} members named `{selector}`; pick one as `{selector}@1` .. `{selector}@{}`",
                several.len(),
                several.len()
            ));
        }
    };
    match &member.kind {
        ArchiveMemberKind::Object(_) => Ok(member.clone()),
        ArchiveMemberKind::ShortImport { symbol, dll } => Err(err!(
            loader,
            "UnsupportedFormat: archive member `{}` is a COFF short import object \
             (imports `{symbol}` from `{dll}`); it holds no code to load",
            member.name
        )),
        ArchiveMemberKind::Other(what) => {
            Err(match model_format_of_bytes(&bytes[member.range()]) {
                Some(format) => model_member_refusal(format),
                None => err!(
                    loader,
                    "UnsupportedFormat: archive member `{}` is {what}, not an object file",
                    member.name
                ),
            })
        }
        ArchiveMemberKind::SymbolIndex | ArchiveMemberKind::LongNames => {
            unreachable!("filtered out above")
        }
    }
}

pub(super) fn classify_member(name: &str, data: &[u8]) -> ArchiveMemberKind {
    if name == "//" {
        return ArchiveMemberKind::LongNames;
    }
    if name == "/" || name == "/SYM64/" || name.starts_with("/<") || name.starts_with("__.SYMDEF") {
        return ArchiveMemberKind::SymbolIndex;
    }
    if let Some(import) = short_import(data) {
        return import;
    }
    if data.starts_with(b"\x00\x00\xff\xff") {
        // Sig1 = 0, Sig2 = 0xffff with a version other than 0: an
        // `ANON_OBJECT_HEADER`, which is how `/bigobj` objects start.
        return ArchiveMemberKind::Other("a COFF anonymous object (bigobj)".to_string());
    }
    if data.starts_with(b"BC\xc0\xde") || data.starts_with(b"\xde\xc0\x17\x0b") {
        return ArchiveMemberKind::Other("LLVM bitcode".to_string());
    }
    if data.starts_with(b"\0asm") {
        return ArchiveMemberKind::Other("a WebAssembly object".to_string());
    }
    if data.starts_with(b"go object ") || data.starts_with(b"!<arch>\n__.PKGDEF") {
        return ArchiveMemberKind::Other("a Go object".to_string());
    }
    if name == "__.PKGDEF" {
        return ArchiveMemberKind::Other("Go export data".to_string());
    }
    if name.starts_with("lib.rmeta") || data.starts_with(b"rust") {
        return ArchiveMemberKind::Other("Rust crate metadata".to_string());
    }
    match LoaderPipeline::route(data) {
        Ok(LoaderRoute::Executable(format)) => ArchiveMemberKind::Object(format!("{format:?}")),
        Ok(LoaderRoute::Container(container)) => {
            ArchiveMemberKind::Other(format!("a nested container ({})", container.as_str()))
        }
        Ok(LoaderRoute::KnownUnsupported(_)) | Err(_) => {
            ArchiveMemberKind::Other("an unrecognised file".to_string())
        }
        Ok(LoaderRoute::Model(format)) => {
            ArchiveMemberKind::Other(format!("a model file ({format})"))
        }
    }
}

/// A COFF `IMPORT_OBJECT_HEADER`: Sig1 = 0, Sig2 = 0xffff, Version = 0, then
/// two NUL-terminated strings after the 20-byte header, the symbol and the
/// DLL it comes from.
fn short_import(data: &[u8]) -> Option<ArchiveMemberKind> {
    if data.len() < 20 || !data.starts_with(b"\x00\x00\xff\xff\x00\x00") {
        return None;
    }
    let mut strings = data[20..].splitn(3, |b| *b == 0);
    let symbol = strings.next()?;
    let dll = strings.next()?;
    Some(ArchiveMemberKind::ShortImport {
        symbol: lossy(symbol),
        dll: lossy(dll),
    })
}

fn trim_field(field: &[u8]) -> &[u8] {
    let end = field
        .iter()
        .rposition(|b| *b != b' ')
        .map_or(0, |last| last + 1);
    &field[..end]
}

fn parse_decimal(field: &[u8]) -> Option<usize> {
    let digits = trim_field(field);
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn malformed(offset: usize, what: &str) -> FissionError {
    err!(
        loader,
        "MalformedHeader: ar archive member at 0x{offset:x}: {what}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One 60-byte member header plus its data and padding.
    fn member(name: &str, data: &[u8]) -> Vec<u8> {
        let mut out = format!(
            "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            0,
            0,
            0,
            644,
            data.len()
        )
        .into_bytes();
        assert_eq!(out.len(), MEMBER_HEADER_LEN);
        out.extend_from_slice(data);
        if out.len() % 2 == 1 {
            out.push(b'\n');
        }
        out
    }

    fn archive(members: &[Vec<u8>]) -> Vec<u8> {
        let mut out = ARCHIVE_MAGIC.to_vec();
        for m in members {
            out.extend_from_slice(m);
        }
        out
    }

    fn minimal_elf_rel() -> Vec<u8> {
        let mut elf = vec![0u8; 64];
        elf[..4].copy_from_slice(b"\x7fELF");
        elf
    }

    #[test]
    fn reads_gnu_short_and_long_names_and_skips_odd_padding() {
        let long = "a_member_name_longer_than_sixteen.o";
        let table = format!("{long}/\n");
        let bytes = archive(&[
            member("/", b"\0\0\0\0"),
            member("//", table.as_bytes()),
            member("short.o/", &minimal_elf_rel()),
            member("/0", b"odd"),
            member("last.o/", &minimal_elf_rel()),
        ]);
        let members = archive_members(&bytes).unwrap().unwrap();
        let names: Vec<_> = members.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, ["/", "//", "short.o", long, "last.o"]);
        assert_eq!(members[0].kind, ArchiveMemberKind::SymbolIndex);
        assert_eq!(members[1].kind, ArchiveMemberKind::LongNames);
        assert_eq!(members[2].kind, ArchiveMemberKind::Object("Elf".into()));
        assert_eq!(&bytes[members[3].range()], b"odd");
        // The member after the odd-sized one is found past its padding byte.
        assert_eq!(members[4].kind, ArchiveMemberKind::Object("Elf".into()));
    }

    #[test]
    fn reads_coff_long_names_terminated_by_nul() {
        let bytes = archive(&[
            member("/", b""),
            member("/", b""),
            member(
                "//",
                b"first_long_coff_member.obj\0second_long_coff_member.obj\0",
            ),
            member("/27", b"xx"),
        ]);
        let members = archive_members(&bytes).unwrap().unwrap();
        assert_eq!(members[3].name, "second_long_coff_member.obj");
    }

    #[test]
    fn reads_bsd_names_stored_before_the_data() {
        let mut data = b"__.SYMDEF SORTED".to_vec();
        data.extend_from_slice(&[0, 0, 0, 0]);
        let mut obj = b"x.o\0\0\0\0\0".to_vec();
        obj.extend_from_slice(&minimal_elf_rel());
        let bytes = archive(&[member("#1/20", &data), member("#1/8", &obj)]);
        let members = archive_members(&bytes).unwrap().unwrap();
        assert_eq!(members[0].name, "__.SYMDEF SORTED");
        assert_eq!(members[0].kind, ArchiveMemberKind::SymbolIndex);
        assert_eq!(members[1].name, "x.o");
        assert_eq!(members[1].size, 64);
        assert_eq!(&bytes[members[1].range()][..4], b"\x7fELF");
    }

    #[test]
    fn identifies_short_imports_and_refuses_to_load_them() {
        let mut import = vec![0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0x64, 0x86];
        import.extend_from_slice(&[0; 12]);
        import.extend_from_slice(b"CreateFileW\0KERNEL32.dll\0");
        let bytes = archive(&[member("KERNEL32.dll/", &import)]);
        let members = archive_members(&bytes).unwrap().unwrap();
        assert_eq!(
            members[0].kind,
            ArchiveMemberKind::ShortImport {
                symbol: "CreateFileW".into(),
                dll: "KERNEL32.dll".into()
            }
        );
        let error = select_archive_member(&bytes, "KERNEL32.dll").unwrap_err();
        assert!(
            error
                .to_string()
                .contains("imports `CreateFileW` from `KERNEL32.dll`")
        );
    }

    #[test]
    fn duplicate_names_need_an_occurrence_and_specials_are_not_members() {
        let bytes = archive(&[
            member("/", b""),
            member("util.o/", &minimal_elf_rel()),
            member("util.o/", &[minimal_elf_rel(), vec![1, 2]].concat()),
        ]);
        let error = select_archive_member(&bytes, "util.o").unwrap_err();
        assert!(
            error.to_string().contains("`util.o@1` .. `util.o@2`"),
            "{error}"
        );
        assert_eq!(select_archive_member(&bytes, "util.o@2").unwrap().size, 66);
        assert!(select_archive_member(&bytes, "util.o@3").is_err());
        assert!(select_archive_member(&bytes, "/").is_err());
        assert!(select_archive_member(&bytes, "missing.o").is_err());
    }

    #[test]
    fn malformed_members_are_errors_not_guesses() {
        let good = archive(&[member("a.o/", &minimal_elf_rel())]);
        let mut truncated = good.clone();
        truncated.truncate(good.len() - 10);
        assert!(archive_members(&truncated).is_err());

        let mut bad_size = good.clone();
        bad_size[8 + 48..8 + 58].copy_from_slice(b"12x4      ");
        assert!(archive_members(&bad_size).is_err());

        let mut bad_end = good.clone();
        bad_end[8 + 58] = b'!';
        assert!(archive_members(&bad_end).is_err());

        let dangling_long = archive(&[member("/5", b"")]);
        assert!(archive_members(&dangling_long).is_err());

        let past_table = archive(&[member("//", b"a.o/\n"), member("/99", b"")]);
        assert!(archive_members(&past_table).is_err());

        let bsd_too_long = archive(&[member("#1/99", b"short")]);
        assert!(archive_members(&bsd_too_long).is_err());

        // A trailing newline after the last member is padding, not a member.
        let mut padded = good.clone();
        padded.push(b'\n');
        assert_eq!(archive_members(&padded).unwrap().unwrap().len(), 1);

        assert_eq!(archive_members(b"not an archive").unwrap(), None);
    }

    #[test]
    fn non_object_members_are_named_for_what_they_are() {
        let bytes = archive(&[
            member("lib.rmeta/", b"rust\0\0\0\x08"),
            member("a.bc/", b"BC\xc0\xde\x35\x14"),
            member("w.o/", b"\0asm\x01\0\0\0"),
            member("nested.a/", b"!<arch>\n"),
        ]);
        let members = archive_members(&bytes).unwrap().unwrap();
        let kinds: Vec<_> = members.iter().map(|m| m.kind.label()).collect();
        assert_eq!(kinds, ["other", "other", "other", "other"]);
        let error = select_archive_member(&bytes, "a.bc").unwrap_err();
        assert!(error.to_string().contains("LLVM bitcode"), "{error}");
        let error = select_archive_member(&bytes, "nested.a").unwrap_err();
        assert!(error.to_string().contains("UnixArchive"), "{error}");
    }
}
