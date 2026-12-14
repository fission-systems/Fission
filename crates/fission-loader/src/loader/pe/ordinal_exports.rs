//! Name a PE import-by-ordinal from the export table of the DLL it imports from.
//!
//! An import by ordinal carries no name: the importer holds only the exporting
//! DLL's file name and a number. The number means something only in that DLL's
//! export directory, so the one honest source for the name is that DLL's own
//! export table -- read from a file on the library search path.
//!
//! Nothing is guessed. A name is attached only when a PE file found by the
//! import's DLL name has an export directory that names that ordinal; the
//! evidence (which file, which bytes) travels with the name as the import's
//! provenance. Every other outcome -- no such file, an unusable file, an
//! ordinal the DLL exports without a name, an ordinal it does not export --
//! leaves `Ordinal_N` in place and records why.

use super::*;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;

/// Largest library file read to look up exports. Export tables sit in the
/// headers' neighbourhood; a file beyond this is not a DLL worth reading whole.
const MAX_LIBRARY_BYTES: u64 = 256 << 20;

/// Largest export table honoured, as in [`PeLoaderImpl::parse_exports`].
const MAX_EXPORTS: u32 = 65_536;

/// What one export-directory slot says about an ordinal.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ExportSlot {
    /// The directory does not export this ordinal (a hole in the address table).
    Absent,
    /// Exported, with no name entry: reachable only by ordinal.
    Unnamed,
    /// Exported under this name.
    Named(String),
}

/// The ordinals one DLL exports, as its export directory states them.
#[derive(Debug)]
struct LibraryExports {
    /// File name as found on disk (not as imported): the evidence's identity.
    file_name: String,
    /// Blake3 of the file's bytes, so a name can be tied to exact bytes
    /// without recording a machine-local path.
    digest: String,
    ordinal_base: u32,
    /// One slot per address-table entry; the ordinal is `ordinal_base + index`.
    slots: Vec<ExportSlot>,
}

impl LibraryExports {
    fn slot(&self, ordinal: u32) -> &ExportSlot {
        ordinal
            .checked_sub(self.ordinal_base)
            .and_then(|index| self.slots.get(index as usize))
            .unwrap_or(&ExportSlot::Absent)
    }

    fn evidence(&self) -> String {
        format!("{}@blake3:{}", self.file_name, &self.digest[..16])
    }
}

/// Why a library file on the search path could not be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unusable {
    TooLarge,
    Unreadable,
    NotAPe,
    /// A PE for another machine or word size; the Windows loader would refuse
    /// to map it into this image's process, so its exports say nothing here.
    ArchitectureMismatch,
}

impl Unusable {
    fn as_str(self) -> &'static str {
        match self {
            Self::TooLarge => "library-too-large",
            Self::Unreadable => "library-unreadable",
            Self::NotAPe => "library-not-a-pe",
            Self::ArchitectureMismatch => "library-architecture-mismatch",
        }
    }
}

#[derive(Debug)]
enum Library {
    NotFound,
    Unusable(Unusable),
    Found(Rc<LibraryExports>),
}

/// The outcome of looking an imported ordinal up.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum OrdinalResolution {
    /// A library on the search path names the ordinal.
    Named { name: String, basis: String },
    /// No library on the search path decided it: nothing found, or no usable
    /// file. The caller may fall back to other evidence.
    NoLibrary { basis: String },
    /// A library was found and does not name the ordinal. That is an answer
    /// about this DLL, so no other table's guess for a differently built DLL
    /// is substituted for it.
    Unnamed { basis: String },
}

/// Looks up imported ordinals in DLLs found on a search path, caching each
/// DLL's parse: a filter importing ~90 ordinals from one DLL reads it once.
pub(super) struct OrdinalResolver {
    search_dirs: Vec<PathBuf>,
    own_file: Option<PathBuf>,
    is_64bit: bool,
    machine: u16,
    libraries: HashMap<String, Library>,
    listings: HashMap<PathBuf, Vec<String>>,
}

impl OrdinalResolver {
    /// `importer_path` is the file being loaded: its directory leads the search
    /// (the Windows application directory), but only when the path names a file
    /// that exists -- a synthetic or in-memory name searches nothing. `library_dirs`
    /// follow in the order given.
    pub(super) fn new(
        importer_path: &str,
        library_dirs: &[PathBuf],
        is_64bit: bool,
        machine: u16,
    ) -> Self {
        let own_file = Some(PathBuf::from(importer_path))
            .filter(|path| !importer_path.is_empty() && path.is_file());
        let mut search_dirs = Vec::new();
        if let Some(own) = &own_file {
            let dir = own.parent().filter(|dir| !dir.as_os_str().is_empty());
            search_dirs.push(dir.unwrap_or_else(|| Path::new(".")).to_path_buf());
        }
        for dir in library_dirs {
            if !search_dirs.contains(dir) {
                search_dirs.push(dir.clone());
            }
        }
        Self {
            search_dirs,
            own_file: own_file.and_then(|path| path.canonicalize().ok()),
            is_64bit,
            machine,
            libraries: HashMap::new(),
            listings: HashMap::new(),
        }
    }

    /// A resolver with an empty search path: every library is not found.
    #[cfg(test)]
    pub(super) fn without_search_path() -> Self {
        Self::new("", &[], true, 0x8664)
    }

    pub(super) fn resolve(&mut self, dll_name: &str, ordinal: u32) -> OrdinalResolution {
        let key = dll_name.to_ascii_lowercase();
        if !self.libraries.contains_key(&key) {
            let library = self.find_library(dll_name);
            self.libraries.insert(key.clone(), library);
        }
        match &self.libraries[&key] {
            Library::NotFound => OrdinalResolution::NoLibrary {
                basis: "unresolved:library-not-found".to_string(),
            },
            Library::Unusable(reason) => OrdinalResolution::NoLibrary {
                basis: format!("unresolved:{}", reason.as_str()),
            },
            Library::Found(exports) => match exports.slot(ordinal) {
                ExportSlot::Named(name) => OrdinalResolution::Named {
                    name: name.clone(),
                    basis: format!("export-table:{}", exports.evidence()),
                },
                ExportSlot::Unnamed => OrdinalResolution::Unnamed {
                    basis: format!("unresolved:unnamed-in:{}", exports.evidence()),
                },
                ExportSlot::Absent => OrdinalResolution::Unnamed {
                    basis: format!("unresolved:not-exported-by:{}", exports.evidence()),
                },
            },
        }
    }

    /// The Windows rule for a module name with no extension: `.dll` is
    /// appended. A name that is a path, or empty, names no file on the search
    /// path.
    fn file_names_for(dll_name: &str) -> Option<String> {
        if dll_name.is_empty() || dll_name.contains(['/', '\\', '\0']) {
            return None;
        }
        if dll_name == "." || dll_name == ".." {
            return None;
        }
        Some(if dll_name.contains('.') {
            dll_name.to_string()
        } else {
            format!("{dll_name}.dll")
        })
    }

    fn find_library(&mut self, dll_name: &str) -> Library {
        let Some(wanted) = Self::file_names_for(dll_name) else {
            return Library::NotFound;
        };
        let mut unusable = None;
        for dir in self.search_dirs.clone() {
            let Some(file_name) = self.matching_file(&dir, &wanted) else {
                continue;
            };
            let path = dir.join(&file_name);
            // An image that imports from a file of its own name is not
            // resolving against itself.
            if self.own_file.is_some() && path.canonicalize().ok() == self.own_file {
                continue;
            }
            match self.read_exports(&path, file_name) {
                Ok(exports) => return Library::Found(Rc::new(exports)),
                Err(reason) => {
                    unusable.get_or_insert(reason);
                }
            }
        }
        unusable.map_or(Library::NotFound, Library::Unusable)
    }

    /// The entry of `dir` whose name equals `wanted` ignoring case, as the
    /// Windows file system does. Several entries can match on a case-sensitive
    /// file system: an exact-case entry wins, then the least by byte order, so
    /// the choice never depends on directory order.
    fn matching_file(&mut self, dir: &Path, wanted: &str) -> Option<String> {
        let names = self.listings.entry(dir.to_path_buf()).or_insert_with(|| {
            let mut names: Vec<String> = std::fs::read_dir(dir)
                .map(|entries| {
                    entries
                        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
                        .collect()
                })
                .unwrap_or_default();
            names.sort();
            names
        });
        let folded = wanted.to_lowercase();
        names
            .iter()
            .find(|name| name.as_str() == wanted)
            .or_else(|| names.iter().find(|name| name.to_lowercase() == folded))
            .cloned()
    }

    fn read_exports(
        &self,
        path: &Path,
        file_name: String,
    ) -> std::result::Result<LibraryExports, Unusable> {
        let metadata = std::fs::metadata(path).map_err(|_| Unusable::Unreadable)?;
        if !metadata.is_file() {
            return Err(Unusable::Unreadable);
        }
        if metadata.len() > MAX_LIBRARY_BYTES {
            return Err(Unusable::TooLarge);
        }
        let bytes = std::fs::read(path).map_err(|_| Unusable::Unreadable)?;
        let pe_file = parse_pe_file(&bytes).map_err(|_| Unusable::NotAPe)?;
        let (is_64bit, opt) = match &pe_file.optional_header {
            PeOptionalHeader::Pe32(opt) => (false, opt),
            PeOptionalHeader::Pe32Plus(opt) => (true, opt),
        };
        if is_64bit != self.is_64bit || pe_file.file_header.machine != self.machine {
            return Err(Unusable::ArchitectureMismatch);
        }
        ensure_image_base_is_mappable(opt.image_base).map_err(|_| Unusable::NotAPe)?;
        let sections = section_infos(&pe_file, opt.image_base);
        let loader = PeLoaderImpl {
            data: &bytes,
            sections: &sections,
            is_64bit,
            language_id: String::new(),
        };
        let (dir_rva, dir_size) = opt
            .data_directories
            .first()
            .map(|dir| (dir.virtual_address, dir.size))
            .unwrap_or((0, 0));
        let (ordinal_base, slots) = if dir_rva == 0 {
            (0, Vec::new())
        } else {
            loader
                .export_slots(dir_rva, dir_size, opt.image_base)
                .map_err(|_| Unusable::NotAPe)?
        };
        Ok(LibraryExports {
            file_name,
            digest: fission_util::blake3::hash(&bytes).to_hex().to_string(),
            ordinal_base,
            slots,
        })
    }
}

impl PeLoaderImpl<'_> {
    /// The export directory as ordinal slots: the ordinal base, and for each
    /// address-table entry whether it is a hole, exported without a name, or
    /// exported under one. A forwarder is an export like any other here.
    ///
    /// When one function has several names the first in name-table order is
    /// kept; the table is sorted by the format, so the choice is stable.
    fn export_slots(
        &self,
        dir_rva: u32,
        _dir_size: u32,
        image_base: u64,
    ) -> Result<(u32, Vec<ExportSlot>)> {
        let offset = self
            .rva_to_file_offset(dir_rva, image_base)
            .ok_or(err!(loader, "Invalid Export Dir RVA"))?;
        let export_dir = self.read_export_directory(offset)?;
        let function_count = export_dir.number_of_functions.min(MAX_EXPORTS);
        let funcs_offset = match export_dir.address_of_functions {
            0 => 0,
            rva => self.rva_to_file_offset(rva, image_base).unwrap_or(0),
        };
        if funcs_offset == 0 {
            return Ok((export_dir.ordinal_base, Vec::new()));
        }

        let mut slots: Vec<ExportSlot> = (0..function_count)
            .map(|index| {
                let rva = self
                    .read_u32(funcs_offset + u64::from(index) * 4)
                    .unwrap_or(0);
                if rva == 0 {
                    ExportSlot::Absent
                } else {
                    ExportSlot::Unnamed
                }
            })
            .collect();

        if export_dir.number_of_names > 0 && export_dir.address_of_names != 0 {
            let names_offset = self
                .rva_to_file_offset(export_dir.address_of_names, image_base)
                .unwrap_or(0);
            let ordinals_offset = self
                .rva_to_file_offset(export_dir.address_of_name_ordinals, image_base)
                .unwrap_or(0);
            if names_offset != 0 && ordinals_offset != 0 {
                for idx in 0..export_dir.number_of_names.min(MAX_EXPORTS) {
                    let name_rva = self
                        .read_u32(names_offset + u64::from(idx) * 4)
                        .unwrap_or(0);
                    let func_idx = self
                        .read_u16(ordinals_offset + u64::from(idx) * 2)
                        .map(usize::from)
                        .unwrap_or(usize::MAX);
                    let Some(slot) = slots.get_mut(func_idx) else {
                        continue;
                    };
                    if name_rva == 0 || *slot != ExportSlot::Unnamed {
                        continue;
                    }
                    if let Some(name) = self
                        .rva_to_file_offset(name_rva, image_base)
                        .map(|name_offset| self.read_string_at(name_offset))
                        .filter(|name| !name.is_empty())
                    {
                        *slot = ExportSlot::Named(name);
                    }
                }
            }
        }
        Ok((export_dir.ordinal_base, slots))
    }
}

#[cfg(test)]
mod tests;
