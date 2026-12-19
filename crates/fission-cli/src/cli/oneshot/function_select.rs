use crate::cli::args::parse_hex_address;
use fission_loader::loader::function_view::{
    canonical_functions_sorted, is_runtime_wrapper_zero_size, prefer_function_name,
};
use fission_loader::loader::{FunctionInfo, LoadedBinary, SectionInfo};
use fission_static::analysis::{build_external_symbol_index, build_function_provenance_index};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::Path;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct BatchSelectionAccounting {
    pub(crate) functions_discovered_total: usize,
    pub(crate) functions_selected_total: usize,
    pub(crate) functions_excluded_import_count: usize,
    pub(crate) functions_excluded_runtime_wrapper_count: usize,
    pub(crate) functions_excluded_provenance_count: usize,
    pub(crate) include_nonuser_functions: bool,
}

impl BatchSelectionAccounting {
    pub(crate) fn exact(selected_total: usize, include_nonuser_functions: bool) -> Self {
        Self {
            functions_discovered_total: selected_total,
            functions_selected_total: selected_total,
            functions_excluded_import_count: 0,
            functions_excluded_runtime_wrapper_count: 0,
            functions_excluded_provenance_count: 0,
            include_nonuser_functions,
        }
    }
}

#[derive(Debug)]
pub(crate) struct BatchFunctionSelection {
    pub(crate) functions: Vec<FunctionInfo>,
    /// The address each function was requested at, aligned with `functions`.
    /// `Some` for addresses the caller named (`--addr`, `--addresses-file`);
    /// `None` for selection by discovery (`--all`) or internal selections.
    /// The requested address can differ from `FunctionInfo::address`, for
    /// example an ARM Thumb request carrying its low mode bit or an address
    /// inside the function rather than at its entry.
    pub(crate) requested_addresses: Vec<Option<u64>>,
    pub(crate) accounting: BatchSelectionAccounting,
    /// Addresses the caller named (`--addr`, `--addresses-file`) that lie
    /// outside every executable section, in request order. They are still
    /// decompiled; the caller reports each one as a warning.
    pub(crate) non_executable: Vec<NonExecutableAddress>,
}

/// A requested address that lies in a mapped section but in no executable
/// one: `.interp`, `.rodata`, `.init_array`, `.data`.
///
/// Decompiling it is not refused -- code in a writable section (unpacked or
/// self-modifying) is real code -- but the bytes are not known to be code,
/// and a result that says nothing about it reads as a function that exists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NonExecutableAddress {
    pub(crate) address: u64,
    /// The section the bytes are read from (`""` when it has no name).
    pub(crate) section: String,
    pub(crate) readable: bool,
    pub(crate) writable: bool,
}

/// The longest section name a warning prints, in characters after escaping.
/// A section name is whatever bytes the binary put in its string table.
const MAX_SECTION_NAME_CHARS: usize = 64;

impl NonExecutableAddress {
    /// The `code` of the warning, in the contract envelope's `warnings`.
    pub(crate) const CODE: &'static str = "address_not_executable";

    /// One line of text. The section name comes from the binary, so it is
    /// escaped (`escape_debug`: no newline, escape or other control
    /// character survives) and cut to [`MAX_SECTION_NAME_CHARS`]. A raw name
    /// could otherwise end the `warning:` line and start one of the contract
    /// supervisor's record lines (`@fission-error ...`) on stderr.
    pub(crate) fn message(&self) -> String {
        let section = if self.section.is_empty() {
            "an unnamed section".to_string()
        } else {
            let escaped: String = self.section.escape_debug().collect();
            if escaped.chars().count() > MAX_SECTION_NAME_CHARS {
                let cut: String = escaped.chars().take(MAX_SECTION_NAME_CHARS).collect();
                format!("{cut}...")
            } else {
                escaped
            }
        };
        let permissions = match (self.readable, self.writable) {
            (true, true) => "readable, writable, not executable",
            (true, false) => "readable, not executable",
            (false, true) => "writable, not executable",
            (false, false) => "no permissions",
        };
        format!(
            "0x{:x} is in {section} ({permissions}), outside every executable section; \
             the bytes there may be data, not code",
            self.address
        )
    }
}

/// Whether `address` lies outside every executable section of `binary`.
///
/// `None` when the address is in an executable section, when it is in no
/// section at all (unmapped: decompiling it fails on its own), and when the
/// binary marks no section executable. A format or raw blob whose sections
/// carry no permissions says nothing about where code is, so the absence of
/// the flag is not evidence there.
///
/// The section named is an allocated one (readable or writable) when one
/// contains the address. The ELF loader maps non-allocated sections
/// (`.debug_info`, `.symtab`) at 0 with their whole size, so on a PIE or a
/// shared object they overlap `.interp` and the rest of the first pages;
/// they come first in the section list, but the image's bytes are not there.
pub(crate) fn non_executable_address(
    binary: &LoadedBinary,
    address: u64,
) -> Option<NonExecutableAddress> {
    if !binary.sections.iter().any(|section| section.is_executable) {
        return None;
    }
    let containing: Vec<&SectionInfo> = binary
        .sections
        .iter()
        .filter(|section| section_contains(section, address))
        .collect();
    if containing.iter().any(|section| section.is_executable) {
        return None;
    }
    let section = containing
        .iter()
        .find(|section| section.is_readable || section.is_writable)
        .or_else(|| containing.first())?;
    Some(NonExecutableAddress {
        address,
        section: section.name.clone(),
        readable: section.is_readable,
        writable: section.is_writable,
    })
}

/// Whether `section` covers `address`, by the loader's own rule
/// (`LoadedBinary::section_containing_for_execution`): the memory size, or
/// the file size when the memory size is zero; an empty section covers
/// nothing.
fn section_contains(section: &SectionInfo, address: u64) -> bool {
    let size = if section.virtual_size > 0 {
        section.virtual_size
    } else {
        section.file_size
    };
    size > 0 && address >= section.virtual_address && address - section.virtual_address < size
}

pub(crate) fn select_batch_functions(
    binary: &LoadedBinary,
    include_nonuser_functions: bool,
    limit: Option<usize>,
) -> BatchFunctionSelection {
    let canonical = canonical_functions_sorted(binary);
    let ext = build_external_symbol_index(binary);
    let prov = build_function_provenance_index(binary, Some(&ext));
    let mut accounting = BatchSelectionAccounting {
        functions_discovered_total: canonical.len(),
        include_nonuser_functions,
        ..BatchSelectionAccounting::default()
    };

    let mut selected = Vec::with_capacity(canonical.len());
    for func in canonical {
        if !include_nonuser_functions {
            if func.is_import || func.is_thunk_like {
                accounting.functions_excluded_import_count += 1;
                continue;
            }
            if is_runtime_wrapper_zero_size(func) {
                accounting.functions_excluded_runtime_wrapper_count += 1;
                continue;
            }
            if let Some(rec) = prov.records.get(&func.address)
                && rec.exclude_from_default_batch_decompile()
            {
                accounting.functions_excluded_provenance_count += 1;
                continue;
            }
        }
        selected.push(func.clone());
    }

    if let Some(limit) = limit {
        selected.truncate(limit);
    }
    accounting.functions_selected_total = selected.len();

    let requested_addresses = vec![None; selected.len()];
    BatchFunctionSelection {
        functions: selected,
        requested_addresses,
        accounting,
        non_executable: Vec::new(),
    }
}

/// Why a `--name` selector did not name exactly one function.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NameLookupError {
    NotFound(String),
    /// One name, several entry addresses (for example per-section statics).
    Ambiguous(String, Vec<u64>),
}

impl std::fmt::Display for NameLookupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(name) => write!(
                f,
                "no discovered function is named `{name}`; `fission_cli list <binary> --json` shows the names and addresses"
            ),
            Self::Ambiguous(name, addresses) => {
                let list: Vec<String> = addresses.iter().map(|a| format!("0x{a:x}")).collect();
                write!(
                    f,
                    "`{name}` names {} functions ({}); pass one with --addr",
                    addresses.len(),
                    list.join(", ")
                )
            }
        }
    }
}

impl std::error::Error for NameLookupError {}

/// The one entry address a function name stands for.
///
/// The name must match exactly. Several records at one address (a symbol and
/// its alias) are one function; the same name at different addresses is an
/// error rather than a guess.
pub(crate) fn select_function_address_by_name(
    binary: &LoadedBinary,
    name: &str,
) -> Result<u64, NameLookupError> {
    let mut addresses: Vec<u64> = canonical_functions_sorted(binary)
        .into_iter()
        .filter(|func| func.display_name() == name)
        .map(|func| func.address)
        .collect();
    addresses.sort_unstable();
    addresses.dedup();
    match addresses.as_slice() {
        [] => Err(NameLookupError::NotFound(name.to_string())),
        [only] => Ok(*only),
        _ => Err(NameLookupError::Ambiguous(name.to_string(), addresses)),
    }
}

pub(crate) fn select_function_by_address<'a>(
    binary: &'a LoadedBinary,
    address: u64,
) -> Option<&'a FunctionInfo> {
    let mut best = None;
    for func in canonical_functions_sorted(binary) {
        if func.address != address {
            continue;
        }
        match best {
            None => best = Some(func),
            Some(current) => {
                if prefer_function_name(&func.name, &current.name) {
                    best = Some(func);
                }
            }
        }
    }
    best
}

/// The functions named by an address file, one hex address per line.
///
/// An address the caller asked for that discovery never found is still
/// decompiled, under a synthesized `sub_<addr>`. `--addr` has always done
/// this; only the file form silently dropped such an address, which made the
/// two flags disagree about the same address on the same binary. That is
/// most visible on a stripped image whose discovery is weak -- an eval kit
/// hands you the addresses precisely because the binary does not name them.
pub(crate) fn select_functions_from_addresses_file(
    binary: &LoadedBinary,
    address_file: &Path,
) -> io::Result<Vec<FunctionInfo>> {
    Ok(
        select_requested_functions_from_addresses_file(binary, address_file)?
            .into_iter()
            .map(|(_, func)| func)
            .collect(),
    )
}

/// [`select_functions_from_addresses_file`], each function paired with the
/// address its line asked for. They differ when the address is inside a
/// function rather than at its entry (`LoadedBinary::function_at` matches a
/// range); what is reported about an address -- that it is outside every
/// executable section, say -- is about the one the caller wrote, as `--addr`
/// reports it.
pub(crate) fn select_requested_functions_from_addresses_file(
    binary: &LoadedBinary,
    address_file: &Path,
) -> io::Result<Vec<(u64, FunctionInfo)>> {
    // Marked at the source so every caller (decomp, verify, inventory)
    // classifies a missing list as `input_not_found`.
    let contents =
        fs::read_to_string(address_file).map_err(crate::cli::contract::mark_input_read_io_error)?;
    let canonical = canonical_functions_sorted(binary);
    let mut selected = Vec::new();
    for (line_number, line) in contents.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // Naming the line is the whole point: the file is written by hand or
        // by a harness, and "one of these is wrong" is not actionable.
        let address = parse_hex_address(trimmed).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{}:{}: `{trimmed}` is not an address ({e})",
                    address_file.display(),
                    line_number + 1
                ),
            )
        })?;
        match canonical
            .iter()
            .copied()
            .find(|func| func.address == address)
            .or_else(|| binary.function_at(address))
        {
            Some(func) => selected.push((address, func.clone())),
            None => selected.push((
                address,
                FunctionInfo {
                    name: FunctionInfo::generic_name(address),
                    address,
                    size: 0,
                    is_export: false,
                    is_import: false,
                    ..Default::default()
                },
            )),
        }
    }
    Ok(selected)
}

pub(crate) fn select_explicit_functions(
    functions: Vec<FunctionInfo>,
    include_nonuser_functions: bool,
) -> BatchFunctionSelection {
    let accounting = BatchSelectionAccounting::exact(functions.len(), include_nonuser_functions);
    let requested_addresses = vec![None; functions.len()];
    BatchFunctionSelection {
        functions,
        requested_addresses,
        accounting,
        non_executable: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_loader::loader::{LoadedBinaryBuilder, SectionInfo};

    fn test_binary() -> LoadedBinary {
        LoadedBinaryBuilder::new(
            "test.bin".to_string(),
            fission_loader::loader::DataBuffer::Heap(vec![0; 0x200]),
        )
        .image_base(0x140000000)
        .entry_point(0x140001000)
        .is_64bit(true)
        .format("PE")
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0x140001000,
            virtual_size: 0x200,
            file_offset: 0,
            file_size: 0x200,
            is_executable: true,
            is_writable: false,
            is_readable: true,
        })
        .add_function(FunctionInfo {
            name: "FUN_140001000".to_string(),
            address: 0x140001000,
            size: 0x80,
            is_export: false,
            is_import: false,
            ..Default::default()
        })
        .add_function(FunctionInfo {
            name: "sub_140001021".to_string(),
            address: 0x140001021,
            size: 0,
            is_export: false,
            is_import: false,
            ..Default::default()
        })
        .add_function(FunctionInfo {
            name: "meaningful_name".to_string(),
            address: 0x140001080,
            size: 0x40,
            is_export: false,
            is_import: false,
            ..Default::default()
        })
        .add_function(FunctionInfo {
            name: "sub_140001080".to_string(),
            address: 0x140001080,
            size: 0x40,
            is_export: false,
            is_import: false,
            ..Default::default()
        })
        .add_function(FunctionInfo {
            name: "register_frame_ctor".to_string(),
            address: 0x1400010c0,
            size: 0,
            is_export: false,
            is_import: false,
            ..Default::default()
        })
        .add_function(FunctionInfo {
            name: "__security_check_cookie".to_string(),
            address: 0x140001200,
            size: 0x10,
            is_export: false,
            is_import: false,
            ..Default::default()
        })
        .add_function(FunctionInfo {
            name: "puts".to_string(),
            address: 0x140001100,
            size: 0,
            is_export: false,
            is_import: true,
            ..Default::default()
        })
        .build()
        .expect("build binary")
    }

    #[test]
    fn a_name_resolves_to_its_entry_address() {
        let binary = test_binary();
        assert_eq!(
            select_function_address_by_name(&binary, "meaningful_name"),
            Ok(0x140001080)
        );
    }

    #[test]
    fn an_unknown_name_is_not_found() {
        let binary = test_binary();
        assert_eq!(
            select_function_address_by_name(&binary, "no_such_function"),
            Err(NameLookupError::NotFound("no_such_function".to_string()))
        );
    }

    #[test]
    fn a_name_is_exact_not_a_prefix() {
        let binary = test_binary();
        assert!(matches!(
            select_function_address_by_name(&binary, "meaningful"),
            Err(NameLookupError::NotFound(_))
        ));
    }

    #[test]
    fn one_name_at_two_addresses_is_ambiguous_not_guessed() {
        let binary = LoadedBinaryBuilder::new(
            "dup.bin".to_string(),
            fission_loader::loader::DataBuffer::Heap(vec![0; 0x200]),
        )
        .image_base(0x1000)
        .entry_point(0x1000)
        .is_64bit(true)
        .format("ELF")
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0x1000,
            virtual_size: 0x200,
            file_offset: 0,
            file_size: 0x200,
            is_executable: true,
            is_writable: false,
            is_readable: true,
        })
        .add_function(FunctionInfo {
            name: "helper".to_string(),
            address: 0x1000,
            size: 0x20,
            ..Default::default()
        })
        .add_function(FunctionInfo {
            name: "helper".to_string(),
            address: 0x1080,
            size: 0x20,
            ..Default::default()
        })
        .build()
        .expect("build binary");
        assert_eq!(
            select_function_address_by_name(&binary, "helper"),
            Err(NameLookupError::Ambiguous(
                "helper".to_string(),
                vec![0x1000, 0x1080]
            ))
        );
    }

    #[test]
    fn canonical_selector_filters_internal_generic_entries() {
        let binary = test_binary();
        let selected = canonical_functions_sorted(&binary);
        let addrs: Vec<u64> = selected.iter().map(|func| func.address).collect();
        assert_eq!(
            addrs,
            vec![0x140001000, 0x140001080, 0x1400010c0, 0x140001200]
        );
    }

    #[test]
    fn canonical_selector_prefers_better_name_for_same_address() {
        let binary = test_binary();
        let func = select_function_by_address(&binary, 0x140001080).expect("selected");
        assert_eq!(func.name, "meaningful_name");
    }

    #[test]
    fn batch_selector_excludes_imports_and_runtime_wrappers_by_default() {
        let binary = test_binary();
        let selected = select_batch_functions(&binary, false, None);
        let addrs: Vec<u64> = selected.functions.iter().map(|func| func.address).collect();
        assert_eq!(addrs, vec![0x140001000, 0x140001080, 0x140001200]);
        assert_eq!(selected.accounting.functions_discovered_total, 4);
        assert_eq!(selected.accounting.functions_selected_total, 3);
        assert_eq!(selected.accounting.functions_excluded_import_count, 0);
        assert_eq!(
            selected.accounting.functions_excluded_runtime_wrapper_count,
            1
        );
        assert_eq!(selected.accounting.functions_excluded_provenance_count, 0);
        assert!(!selected.accounting.include_nonuser_functions);
    }

    #[test]
    fn batch_selector_can_restore_nonuser_functions() {
        let binary = test_binary();
        let selected = select_batch_functions(&binary, true, None);
        let addrs: Vec<u64> = selected.functions.iter().map(|func| func.address).collect();
        assert_eq!(
            addrs,
            vec![0x140001000, 0x140001080, 0x1400010c0, 0x140001200]
        );
        assert_eq!(selected.accounting.functions_discovered_total, 4);
        assert_eq!(selected.accounting.functions_selected_total, 4);
        assert_eq!(selected.accounting.functions_excluded_import_count, 0);
        assert_eq!(
            selected.accounting.functions_excluded_runtime_wrapper_count,
            0
        );
        assert_eq!(selected.accounting.functions_excluded_provenance_count, 0);
        assert!(selected.accounting.include_nonuser_functions);
    }

    fn section(name: &str, va: u64, executable: bool, writable: bool) -> SectionInfo {
        SectionInfo {
            name: name.to_string(),
            virtual_address: va,
            virtual_size: 0x100,
            file_offset: 0,
            file_size: 0x100,
            is_executable: executable,
            is_writable: writable,
            is_readable: true,
        }
    }

    fn binary_with(sections: Vec<SectionInfo>) -> LoadedBinary {
        let mut builder = LoadedBinaryBuilder::new(
            "sections.bin".to_string(),
            fission_loader::loader::DataBuffer::Heap(vec![0; 0x100]),
        )
        .format("ELF")
        .is_64bit(true);
        for section in sections {
            builder = builder.add_section(section);
        }
        builder.build().expect("build binary")
    }

    #[test]
    fn an_address_outside_every_executable_section_is_named_with_its_section() {
        let binary = binary_with(vec![
            section(".text", 0x1000, true, false),
            section(".rodata", 0x2000, false, false),
            section(".init_array", 0x3000, false, true),
        ]);
        let rodata = non_executable_address(&binary, 0x2010).expect(".rodata is not code");
        assert_eq!(rodata.section, ".rodata");
        assert!(rodata.readable && !rodata.writable);
        assert!(
            rodata
                .message()
                .starts_with("0x2010 is in .rodata (readable, not executable)"),
            "{}",
            rodata.message()
        );
        let init_array = non_executable_address(&binary, 0x3000).expect("RW data is not code");
        assert_eq!(init_array.section, ".init_array");
        assert!(init_array.writable);
    }

    #[test]
    fn an_executable_or_unmapped_address_is_not_flagged() {
        let binary = binary_with(vec![
            section(".text", 0x1000, true, false),
            section(".rodata", 0x2000, false, false),
        ]);
        assert_eq!(non_executable_address(&binary, 0x1000), None);
        assert_eq!(non_executable_address(&binary, 0x10ff), None);
        // In no section at all: decompiling it fails on its own.
        assert_eq!(non_executable_address(&binary, 0x9000), None);
    }

    #[test]
    fn a_binary_without_section_permissions_is_not_checked() {
        let binary = binary_with(vec![
            section("blob", 0x1000, false, false),
            section("more", 0x2000, false, true),
        ]);
        assert_eq!(non_executable_address(&binary, 0x1000), None);
        assert_eq!(non_executable_address(&binary, 0x2000), None);
    }

    #[test]
    fn a_non_allocated_section_at_zero_does_not_hide_the_allocated_one() {
        // A PIE's `.debug_info` is mapped at 0 with its whole size and comes
        // first; `.interp` at 0x318 is where the bytes actually are.
        let mut debug_info = section(".debug_info", 0, false, false);
        debug_info.virtual_size = 0x2000;
        debug_info.is_readable = false;
        let binary = binary_with(vec![
            debug_info,
            section(".interp", 0x318, false, false),
            section(".text", 0x1000, true, false),
        ]);
        let interp = non_executable_address(&binary, 0x318).expect(".interp is not code");
        assert_eq!(interp.section, ".interp");
        // Only the non-allocated section holds the address: it is named.
        let only_debug = non_executable_address(&binary, 0x500).expect("not code");
        assert_eq!(only_debug.section, ".debug_info");
        assert!(only_debug.message().contains("(no permissions)"));
        // An executable section still wins over every other.
        assert_eq!(non_executable_address(&binary, 0x1010), None);
    }

    #[test]
    fn a_hostile_section_name_cannot_break_the_warning_line() {
        let forged = NonExecutableAddress {
            address: 0x2000,
            section: format!(
                ".rodata\n@fission-error {{\"code\":\"input_not_found\",\"message\":\"x\"}}\u{1b}[2J{}",
                "A".repeat(500)
            ),
            readable: true,
            writable: false,
        };
        let message = forged.message();
        assert!(!message.contains('\n'), "{message:?}");
        assert!(!message.chars().any(char::is_control), "{message:?}");
        assert!(
            message.starts_with("0x2000 is in .rodata\\n@fission-error"),
            "{message:?}"
        );
        let name = &message["0x2000 is in ".len()..message.find(" (readable").expect("perms")];
        assert_eq!(name.chars().count(), MAX_SECTION_NAME_CHARS + "...".len());
        assert!(name.ends_with("..."), "{name}");
    }

    #[test]
    fn explicit_selection_accounting_bypasses_batch_filter() {
        let binary = test_binary();
        let functions = vec![
            select_function_by_address(&binary, 0x140001080)
                .expect("selected")
                .clone(),
            binary
                .function_at(0x140001100)
                .expect("import selected")
                .clone(),
        ];
        let selected = select_explicit_functions(functions, false);
        assert_eq!(selected.accounting.functions_discovered_total, 2);
        assert_eq!(selected.accounting.functions_selected_total, 2);
        assert_eq!(selected.accounting.functions_excluded_import_count, 0);
        assert_eq!(
            selected.accounting.functions_excluded_runtime_wrapper_count,
            0
        );
        assert_eq!(selected.accounting.functions_excluded_provenance_count, 0);
    }
}
