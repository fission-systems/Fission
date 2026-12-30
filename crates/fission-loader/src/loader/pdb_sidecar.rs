use crate::loader::demangle::demangle;
use crate::loader::pdb_registers;
use crate::loader::types::{
    DwarfFrameBase, DwarfFunctionInfo, DwarfLocalVar, DwarfLocation, DwarfParamInfo,
    InferredFieldInfo, InferredTypeInfo, LoadedBinary, PdbDebugInfo, PdbFunctionInfo,
};
use anyhow::{Context, Result};
use pdb::{FallibleIterator, IdIndex, SymbolData, TypeData, TypeIndex};
use std::collections::HashMap;
use std::fs::File;
use std::path::{Path, PathBuf};

/// CodeView `S_FRAMEPROC` record kind. The `pdb` crate doesn't parse this
/// symbol into `SymbolData` at all (`.parse()` returns `Err`), but it's the
/// only source of the frame size and parameter/local frame-pointer register
/// info needed to classify `S_REGREL32` symbols -- see
/// `parse_frame_proc`/`classify_register_relative`.
const S_FRAMEPROC: u16 = 0x1012;

pub fn ingest_pdb_function_facts(binary: &mut LoadedBinary) -> Result<usize> {
    let Some(pdb_path) = resolve_pdb_sidecar_path(binary.inner(), Path::new(&binary.inner().path))
    else {
        return Ok(0);
    };

    let file = File::open(&pdb_path)
        .with_context(|| format!("open PDB sidecar {}", pdb_path.display()))?;
    let mut pdb = pdb::PDB::open(file)
        .with_context(|| format!("parse PDB sidecar {}", pdb_path.display()))?;

    let pdb_info = pdb.pdb_information().context("read PDB information")?;
    if !pdb_matches_image(binary.inner().pdb_debug_info.as_ref(), &pdb_info) {
        anyhow::bail!("PDB metadata does not match image debug record");
    }

    let address_map = pdb.address_map().context("build PDB address map")?;
    let registers = pdb_registers::CodeViewRegisters::for_language(
        binary.sleigh_language_id().unwrap_or(&binary.arch_spec),
        binary.is_64bit,
    );
    let type_information = pdb
        .type_information()
        .context("read PDB type information")?;
    let mut type_finder = type_information.finder();
    {
        let mut iter = type_information.iter();
        while let Some(_item) = iter.next().context("iterate PDB type information")? {
            type_finder.update(&iter);
        }
    }
    let id_information = pdb.id_information().ok();
    let id_finder = match id_information.as_ref() {
        Some(info) => {
            let mut finder = info.finder();
            let mut iter = info.iter();
            while let Some(_item) = iter.next().context("iterate PDB id information")? {
                finder.update(&iter);
            }
            Some(finder)
        }
        None => None,
    };

    let dbi = pdb
        .debug_information()
        .context("read PDB debug information")?;
    let mut modules = dbi.modules().context("read PDB module list")?;
    let mut functions = HashMap::<u64, PdbFunctionInfo>::new();

    while let Some(module) = modules.next().context("iterate PDB modules")? {
        let Some(module_info) = pdb
            .module_info(&module)
            .with_context(|| format!("read PDB module info {}", module.module_name()))?
        else {
            continue;
        };

        let mut symbols = module_info.symbols().context("read PDB module symbols")?;
        let mut current: Option<PendingFunction> = None;

        while let Some(symbol) = symbols.next().context("iterate PDB symbols")? {
            let symbol_index = symbol.index();

            if let Some(mut pending) = current.take() {
                if symbol_index == pending.end {
                    pending.finalize();
                    merge_pdb_function(&mut functions, pending.info);
                    // current stays None: falls through to the "start a new
                    // pending function" check below, same as the original
                    // control flow.
                } else if symbol.raw_kind() == S_FRAMEPROC {
                    // Not parseable via symbol.parse() at all (see the
                    // S_FRAMEPROC doc comment) -- read raw_bytes() directly.
                    pending.observe_frame_proc(symbol.raw_bytes());
                    current = Some(pending);
                } else if let Ok(symbol_data) = symbol.parse() {
                    pending.observe_symbol(
                        &symbol_data,
                        &type_information,
                        &type_finder,
                        id_information.as_ref(),
                        id_finder.as_ref(),
                    );
                    current = Some(pending);
                } else {
                    current = Some(pending);
                }
            }

            if current.is_none() {
                if let Ok(symbol_data) = symbol.parse() {
                    if let Some(pending) = PendingFunction::from_symbol(
                        binary.image_base,
                        binary.is_64bit,
                        registers,
                        &address_map,
                        &symbol,
                        &symbol_data,
                        &type_information,
                        &type_finder,
                        id_information.as_ref(),
                        id_finder.as_ref(),
                    ) {
                        current = Some(pending);
                    }
                }
            }
        }

        if let Some(mut pending) = current.take() {
            pending.finalize();
            merge_pdb_function(&mut functions, pending.info);
        }
    }

    let count = functions.len();
    std::sync::Arc::make_mut(&mut binary.pdb_functions).extend(functions);

    let struct_types = extract_pdb_struct_types(&type_information, &type_finder)
        .context("extract PDB struct/class layouts")?;
    binary.inner_mut().inferred_types.extend(struct_types);

    Ok(count)
}

/// Extract struct/class/interface layouts (name, kind, size, real field
/// name/type/offset) from every named `TypeData::Class` in the PDB's type
/// stream -- the PDB-side equivalent of DWARF's `DwarfAnalyzer::extract_type_info`.
/// Anonymous classes and forward declarations (`fields: None`, or a
/// `FieldList` this function can't resolve) are skipped rather than
/// producing an empty/partial entry.
fn extract_pdb_struct_types(
    type_information: &pdb::TypeInformation<'_>,
    type_finder: &pdb::TypeFinder<'_>,
) -> Result<Vec<InferredTypeInfo>> {
    let mut types = Vec::new();
    let mut iter = type_information.iter();
    while let Some(item) = iter.next().context("iterate PDB type information")? {
        let Ok(TypeData::Class(class)) = item.parse() else {
            continue;
        };
        let name = class.name.to_string().trim().to_string();
        if name.is_empty() {
            continue;
        }
        let Some(fields_index) = class.fields else {
            continue; // forward declaration only
        };
        let members = resolve_field_list_members(fields_index, type_information, type_finder);
        if members.is_empty() {
            // A real, laid-out class always has at least one LF_MEMBER in
            // its field list; an empty result here means either a
            // genuinely empty class or (more likely) an unresolvable
            // FieldList -- either way, not useful to surface.
            continue;
        }
        let kind = match class.kind {
            pdb::ClassKind::Class => "class",
            pdb::ClassKind::Struct => "struct",
            pdb::ClassKind::Interface => "interface",
        };
        types.push(InferredTypeInfo {
            name: name.clone(),
            mangled_name: name,
            kind: kind.to_string(),
            source: "pdb".to_string(),
            fields: members,
            size: u32::try_from(class.size).unwrap_or(0),
            metadata_address: 0,
            vtables: Vec::new(),
            bases: Vec::new(),
        });
    }
    Ok(types)
}

/// Resolve a `TypeData::FieldList`'s `TypeData::Member` entries into
/// `InferredFieldInfo`, following the `continuation` chain PDB uses to
/// split large field lists across multiple linked records. Non-`Member`
/// entries (base classes, methods, vtable pointers, nested types) are
/// skipped -- `InferredFieldInfo` has no shape for them.
fn resolve_field_list_members(
    fields_index: TypeIndex,
    type_information: &pdb::TypeInformation<'_>,
    type_finder: &pdb::TypeFinder<'_>,
) -> Vec<InferredFieldInfo> {
    let mut members = Vec::new();
    let mut next = Some(fields_index);
    let mut visited = std::collections::HashSet::new();
    while let Some(index) = next {
        if !visited.insert(index) {
            break; // guard against a malformed cyclic continuation chain
        }
        let Ok(item) = type_finder.find(index) else {
            break;
        };
        let Ok(TypeData::FieldList(field_list)) = item.parse() else {
            break;
        };
        for field in &field_list.fields {
            let TypeData::Member(member) = field else {
                continue;
            };
            let name = member.name.to_string().trim().to_string();
            if name.is_empty() {
                continue;
            }
            let type_name = resolve_symbol_type_name(
                member.field_type,
                type_information,
                type_finder,
                None,
                None,
            )
            .unwrap_or_else(|| "unknown".to_string());
            members.push(InferredFieldInfo {
                name,
                type_name,
                offset: u32::try_from(member.offset).unwrap_or(0),
                size: 0, // PDB LF_MEMBER carries no per-field size (DWARF's
                         // extract_member_info leaves ordinary members at 0 too).
            });
        }
        next = field_list.continuation;
    }
    members
}

/// Parsed `S_FRAMEPROC` fields relevant to classifying `S_REGREL32`
/// symbols. Layout (`llvm::codeview::FrameProcSym` /
/// `SymbolRecordMapping.cpp`, since the `pdb` crate doesn't parse this
/// symbol kind at all): after the 2-byte record kind already consumed by
/// `raw_bytes()`'s caller,
/// `TotalFrameBytes: u32, PaddingFrameBytes: u32, OffsetToPadding: u32,
/// BytesOfCalleeSavedRegisters: u32, OffsetOfExceptionHandler: u32,
/// SectionIdOfExceptionHandler: u16, Flags: u32` -- `Flags` bits 14-15
/// encode the local-variable frame-pointer register, bits 16-17 the
/// parameter frame-pointer register, each a 2-bit `EncodedFramePtrReg`
/// (0=None, 1=StackPtr, 2=FramePtr, 3=BasePtr) resolved to a name via
/// `pdb_registers::frame_ptr_register_name`.
#[derive(Debug)]
struct FrameProcInfo {
    total_frame_bytes: u32,
    param_fp_reg: Option<&'static str>,
    local_fp_reg: Option<&'static str>,
}

fn parse_frame_proc(
    raw_bytes: &[u8],
    registers: Option<pdb_registers::CodeViewRegisters>,
) -> Option<FrameProcInfo> {
    if raw_bytes.len() < 28 {
        return None;
    }
    let total_frame_bytes = u32::from_le_bytes(raw_bytes[2..6].try_into().ok()?);
    let flags = u32::from_le_bytes(raw_bytes[24..28].try_into().ok()?);
    let local_encoded = ((flags >> 14) & 0x3) as u8;
    let param_encoded = ((flags >> 16) & 0x3) as u8;
    Some(FrameProcInfo {
        total_frame_bytes,
        local_fp_reg: registers
            .and_then(|registers| pdb_registers::frame_ptr_register_name(registers, local_encoded)),
        param_fp_reg: registers
            .and_then(|registers| pdb_registers::frame_ptr_register_name(registers, param_encoded)),
    })
}

enum VariableRole {
    Param,
    Local,
    Unknown,
}

/// Classify an `S_REGREL32` symbol as a parameter or a local variable.
///
/// Old-style CodeView (no `S_LOCAL`/`S_DEFRANGE_*` pair -- confirmed via
/// `llvm-pdbutil dump --symbols` against a real PDB: some functions emit
/// *only* `S_REGREL32` for every parameter and local, with no `isparam`
/// flag anywhere) carries no explicit parameter/local marker on the symbol
/// itself. Ghidra's own PDB analyzer (`RegisterRelativeSymbolApplier.java`)
/// resolves this the same way real debuggers do: by where the offset falls
/// relative to the function's own frame.
///
/// - If the parameter and local frame-pointer registers differ (both
///   present in `S_FRAMEPROC`), the register the symbol is relative to
///   *is* the classification -- no arithmetic needed.
/// - If they're the same register (the common case for x64's RSP-relative,
///   frame-pointer-omitted frames -- confirmed in the same real PDB), fall
///   back to the standard convention: parameters live in the
///   caller-reserved home/shadow space *above* this function's own frame,
///   i.e. at `offset >= total_frame_bytes + return_address_size`; locals
///   live within the frame, below that threshold. Verified against a real
///   case: `printf`'s wrapper (frame size 80, x64) has `_Format`
///   (offset 96, a real parameter) above the threshold and `_Result`
///   (offset 32, a genuine local accumulator) below it.
/// - If no `S_FRAMEPROC` was observed for this function at all, or the
///   register doesn't match either known frame pointer, there's no
///   confident signal -- returns `Unknown`, which the caller treats as a
///   local (see `observe_symbol`'s `RegisterRelative` arm: the least
///   harmful assumption, since fabricating a phantom "parameter" that
///   doesn't match the type signature's argument count would be worse
///   than a real parameter merely being misfiled as a local).
fn classify_register_relative(
    frame_info: Option<&FrameProcInfo>,
    is_64bit: bool,
    reg_name: &str,
    offset: i32,
) -> VariableRole {
    let Some(info) = frame_info else {
        return VariableRole::Unknown;
    };
    let matches_param = info.param_fp_reg == Some(reg_name);
    let matches_local = info.local_fp_reg == Some(reg_name);
    let regs_differ = info.param_fp_reg.is_some()
        && info.local_fp_reg.is_some()
        && info.param_fp_reg != info.local_fp_reg;

    if regs_differ {
        if matches_param {
            return VariableRole::Param;
        }
        if matches_local {
            return VariableRole::Local;
        }
        return VariableRole::Unknown;
    }

    if matches_param || matches_local {
        let pointer_size: i64 = if is_64bit { 8 } else { 4 };
        // Anchored on a frame pointer, the register points at the saved frame
        // pointer: the return address is above it and the incoming parameters
        // start at `2 * ptr`, whatever the size of the frame below. Anchored
        // on the stack pointer it points at the bottom of the frame, and the
        // parameters start above the frame and the return address.
        // In 64 bits: a frame size near `u32::MAX` plus the return address
        // does not fit an `i32`, and the sum used to overflow there -- in
        // release, to a negative threshold that made every slot a parameter.
        let threshold = if matches!(reg_name, "ebp" | "rbp" | "fbp") {
            2 * pointer_size
        } else {
            i64::from(info.total_frame_bytes) + pointer_size
        };
        return if i64::from(offset) >= threshold {
            VariableRole::Param
        } else {
            VariableRole::Local
        };
    }

    VariableRole::Unknown
}

#[derive(Debug)]
struct PendingFunction {
    end: pdb::SymbolIndex,
    info: PdbFunctionInfo,
    pending_param_names: Vec<String>,
    is_64bit: bool,
    /// The image machine's CodeView register numbering; `None` for a machine
    /// whose numbering is not carried, whose register-located symbols then
    /// get no register.
    registers: Option<pdb_registers::CodeViewRegisters>,
    /// Set once an `S_FRAMEPROC` symbol is observed for this function
    /// (real PDBs emit it once, immediately after the opening
    /// `S_GPROC32`/`S_LPROC32`, before any locals -- so this is populated
    /// well before any `S_REGREL32` needs it in practice).
    frame_info: Option<FrameProcInfo>,
}

impl PendingFunction {
    fn from_symbol(
        image_base: u64,
        is_64bit: bool,
        registers: Option<pdb_registers::CodeViewRegisters>,
        address_map: &pdb::AddressMap<'_>,
        symbol: &pdb::Symbol<'_>,
        symbol_data: &SymbolData<'_>,
        type_information: &pdb::TypeInformation<'_>,
        type_finder: &pdb::TypeFinder<'_>,
        id_information: Option<&pdb::IdInformation<'_>>,
        id_finder: Option<&pdb::IdFinder<'_>>,
    ) -> Option<Self> {
        let SymbolData::Procedure(proc) = symbol_data else {
            return None;
        };
        let rva = proc.offset.to_rva(address_map)?;
        let address = image_base + u64::from(rva.0);
        let (return_type, param_types) = resolve_function_signature(
            symbol.raw_kind(),
            proc.type_index,
            type_information,
            type_finder,
            id_information,
            id_finder,
        );

        let name = demangle(&proc.name.to_string());
        let params = param_types
            .into_iter()
            .map(|(type_name, byte_size)| DwarfParamInfo {
                byte_size,
                name: String::new(),
                type_name,
                location: DwarfLocation::Unknown,
            })
            .collect();

        Some(Self {
            end: proc.end,
            info: DwarfFunctionInfo {
                address,
                name,
                return_type,
                params,
                variadic: false,
                local_vars: Vec::new(),
                frame_base: DwarfFrameBase::Unknown,
                size: u64::from(proc.len),
            },
            pending_param_names: Vec::new(),
            is_64bit,
            registers,
            frame_info: None,
        })
    }

    fn observe_frame_proc(&mut self, raw_bytes: &[u8]) {
        if let Some(info) = parse_frame_proc(raw_bytes, self.registers) {
            self.frame_info = Some(info);
        }
    }

    fn observe_symbol(
        &mut self,
        symbol_data: &SymbolData<'_>,
        type_information: &pdb::TypeInformation<'_>,
        type_finder: &pdb::TypeFinder<'_>,
        id_information: Option<&pdb::IdInformation<'_>>,
        id_finder: Option<&pdb::IdFinder<'_>>,
    ) {
        match symbol_data {
            SymbolData::Local(local)
                if local.flags.isparam
                    && !local.flags.isoptimizedout
                    && !local.name.to_string().trim().is_empty() =>
            {
                self.pending_param_names
                    .push(local.name.to_string().trim().to_string());
                if let Some(param) = self.info.params.get_mut(self.pending_param_names.len() - 1) {
                    if param.type_name.trim().is_empty() {
                        if let Some(type_name) = resolve_symbol_type_name(
                            local.type_index,
                            type_information,
                            type_finder,
                            id_information,
                            id_finder,
                        ) {
                            param.type_name = type_name;
                        }
                    }
                }
            }
            // A genuine local (not a parameter): `S_LOCAL` without a
            // register/stack home means its location lives in a following
            // `S_DEFRANGE_*` record this crate doesn't parse, so at least
            // capture the name/type -- still strictly better than nothing.
            SymbolData::Local(local) if !local.flags.isparam && !local.flags.isoptimizedout => {
                let name = local.name.to_string().trim().to_string();
                if !name.is_empty() {
                    let type_name = resolve_symbol_type_name(
                        local.type_index,
                        type_information,
                        type_finder,
                        id_information,
                        id_finder,
                    )
                    .unwrap_or_default();
                    self.info.local_vars.push(DwarfLocalVar {
                        name,
                        type_name,
                        location: DwarfLocation::Unknown,
                        // PDB carries no lexical-block PC-range scoping in
                        // this crate's coverage.
                        scope: None,
                    });
                }
            }
            // Old-style CodeView: name, type, *and* a real fixed location
            // in one record, with no isparam-equivalent flag at all (see
            // `classify_register_relative`'s doc comment for why that
            // needs S_FRAMEPROC to resolve).
            SymbolData::RegisterRelative(rr) => {
                let name = rr.name.to_string().trim().to_string();
                if name.is_empty() {
                    return;
                }
                let type_name = resolve_symbol_type_name(
                    rr.type_index,
                    type_information,
                    type_finder,
                    id_information,
                    id_finder,
                )
                .unwrap_or_default();
                let location = DwarfLocation::StackOffset(i64::from(rr.offset));
                let register = self
                    .registers
                    .and_then(|registers| pdb_registers::register_name(registers, rr.register.0));
                let role = match register {
                    Some(reg_name) => classify_register_relative(
                        self.frame_info.as_ref(),
                        self.is_64bit,
                        reg_name,
                        rr.offset,
                    ),
                    None => VariableRole::Unknown,
                };
                match role {
                    VariableRole::Param => {
                        self.pending_param_names.push(name);
                        let idx = self.pending_param_names.len() - 1;
                        if let Some(param) = self.info.params.get_mut(idx) {
                            if param.type_name.trim().is_empty() {
                                param.type_name = type_name;
                            }
                            if matches!(param.location, DwarfLocation::Unknown) {
                                param.location = location;
                            }
                        }
                    }
                    VariableRole::Local | VariableRole::Unknown => {
                        self.info.local_vars.push(DwarfLocalVar {
                            name,
                            type_name,
                            location,
                            scope: None,
                        });
                    }
                }
            }
            // A variable resident in a single register for its whole
            // lifetime. Always treated as a local: unlike S_REGREL32,
            // there's no frame-relative offset to classify against a
            // parameter/local boundary, and this symbol kind didn't appear
            // even once in the real PDB this was validated against, so a
            // register-resident parameter (possible but rare) being
            // labeled a "local" here is a documented simplification, not
            // an observed regression.
            SymbolData::RegisterVariable(rv) => {
                let name = rv.name.to_string().trim().to_string();
                if name.is_empty() {
                    return;
                }
                let type_name = resolve_symbol_type_name(
                    rv.type_index,
                    type_information,
                    type_finder,
                    id_information,
                    id_finder,
                )
                .unwrap_or_default();
                let location = self
                    .registers
                    .and_then(|registers| pdb_registers::register_name(registers, rv.register.0))
                    .map(|n| DwarfLocation::Register(n.to_string()))
                    .unwrap_or(DwarfLocation::Unknown);
                self.info.local_vars.push(DwarfLocalVar {
                    name,
                    type_name,
                    location,
                    scope: None,
                });
            }
            _ => {}
        }
    }

    fn finalize(&mut self) {
        for (param, name) in self
            .info
            .params
            .iter_mut()
            .zip(self.pending_param_names.iter())
        {
            if param.name.trim().is_empty() {
                param.name = name.clone();
            }
        }
    }
}

fn merge_pdb_function(functions: &mut HashMap<u64, PdbFunctionInfo>, candidate: PdbFunctionInfo) {
    let score = score_function_info(&candidate);
    match functions.get(&candidate.address) {
        Some(existing) if score_function_info(existing) >= score => {}
        _ => {
            functions.insert(candidate.address, candidate);
        }
    }
}

fn score_function_info(info: &PdbFunctionInfo) -> usize {
    usize::from(!info.name.trim().is_empty())
        + usize::from(info.return_type.is_some())
        + info
            .params
            .iter()
            .map(|param| {
                usize::from(!param.name.trim().is_empty())
                    + usize::from(!param.type_name.trim().is_empty())
            })
            .sum::<usize>()
}

fn resolve_pdb_sidecar_path(
    info: &crate::loader::types::LoadedBinaryInner,
    binary_path: &Path,
) -> Option<PathBuf> {
    sidecar_candidates(info, binary_path)
        .into_iter()
        .find(|path| path.is_file())
}

/// Where the PDB of the image at `binary_path` is looked for, in order.
pub(in crate::loader) fn sidecar_candidates(
    info: &crate::loader::types::LoadedBinaryInner,
    binary_path: &Path,
) -> Vec<PathBuf> {
    let Some(debug) = info.pdb_debug_info.as_ref() else {
        return Vec::new();
    };
    let mut candidates = Vec::new();

    if let Some(path_hint) = debug.path_hint.as_deref() {
        if let Some(file_name) = pdb_hint_file_name(path_hint) {
            // CodeView paths come from the input PE. Honor only the filename
            // and search beside the image; never open the path the PE names.
            candidates.push(binary_path.with_file_name(file_name));
        }
    }

    candidates.push(binary_path.with_extension("pdb"));

    let mut seen = std::collections::HashSet::new();
    candidates.retain(|path| seen.insert(path.clone()));
    candidates
}

/// Extract a safe sibling filename from a PE's CodeView path. PE paths may
/// use Windows separators even when inspected on a Unix host, so split both.
fn pdb_hint_file_name(path_hint: &str) -> Option<&str> {
    let file_name = path_hint.rsplit(['/', '\\']).next()?;
    if file_name.is_empty() || matches!(file_name, "." | "..") || file_name.contains(':') {
        return None;
    }
    Some(file_name)
}

fn pdb_matches_image(debug: Option<&PdbDebugInfo>, pdb_info: &pdb::PDBInformation<'_>) -> bool {
    pdb_identity_matches(debug, pdb_info.guid.to_bytes_le(), pdb_info.age)
}

/// Does a PDB with this signature belong to the image whose CodeView record is
/// `debug`?
///
/// `guid_le` is the GUID in the byte order a CodeView `RSDS` record stores it
/// (`Data1`..`Data3` little-endian), which is the order `guid_hex` was read in.
/// An image that records no GUID (`NB10`, or no CodeView record at all) cannot
/// be checked against one, so only the age applies.
///
/// A PDB whose age is *newer* than the image's is accepted -- incremental links
/// bump the PDB's age without rewriting the image -- but never an older one.
fn pdb_identity_matches(debug: Option<&PdbDebugInfo>, guid_le: [u8; 16], age: u32) -> bool {
    let Some(debug) = debug else {
        return true;
    };

    if let Some(expected_guid) = debug.guid_hex.as_deref() {
        let actual: String = guid_le.iter().map(|byte| format!("{byte:02x}")).collect();
        if !actual.eq_ignore_ascii_case(expected_guid) {
            return false;
        }
    }

    if let Some(expected_age) = debug.age {
        if age < expected_age {
            return false;
        }
    }

    true
}

fn resolve_function_signature(
    symbol_kind: pdb::SymbolKind,
    type_index: TypeIndex,
    type_information: &pdb::TypeInformation<'_>,
    type_finder: &pdb::TypeFinder<'_>,
    id_information: Option<&pdb::IdInformation<'_>>,
    id_finder: Option<&pdb::IdFinder<'_>>,
) -> (Option<String>, Vec<(String, Option<u64>)>) {
    if let Some(signature) =
        resolve_signature_from_type_index(type_index, type_information, type_finder)
    {
        return signature;
    }

    if is_id_procedure_symbol(symbol_kind) {
        if let (Some(id_information), Some(id_finder)) = (id_information, id_finder) {
            if let Some(signature) = resolve_signature_from_id_index(
                IdIndex(type_index.0),
                id_information,
                id_finder,
                type_information,
                type_finder,
            ) {
                return signature;
            }
        }
    }

    (None, Vec::new())
}

fn is_id_procedure_symbol(kind: pdb::SymbolKind) -> bool {
    matches!(kind, 0x1147 | 0x1148 | 0x1156)
}

fn resolve_signature_from_id_index(
    id_index: IdIndex,
    _id_information: &pdb::IdInformation<'_>,
    id_finder: &pdb::IdFinder<'_>,
    type_information: &pdb::TypeInformation<'_>,
    type_finder: &pdb::TypeFinder<'_>,
) -> Option<(Option<String>, Vec<(String, Option<u64>)>)> {
    let item = id_finder.find(id_index).ok()?;
    match item.parse().ok()? {
        pdb::IdData::Function(function) => {
            resolve_signature_from_type_index(function.function_type, type_information, type_finder)
        }
        pdb::IdData::MemberFunction(function) => {
            resolve_signature_from_type_index(function.function_type, type_information, type_finder)
        }
        _ => None,
    }
}

/// How many type records one name or signature may pass through.
///
/// Type records refer to each other by index, and nothing in the format
/// stops a pointer, modifier or array from naming itself or an ancestor; the
/// resolvers below followed such a chain until the stack overflowed. Real
/// types nest a handful of levels (`const char *const *` is four).
const MAX_TYPE_DEPTH: usize = 64;

fn resolve_signature_from_type_index(
    type_index: TypeIndex,
    type_information: &pdb::TypeInformation<'_>,
    type_finder: &pdb::TypeFinder<'_>,
) -> Option<(Option<String>, Vec<(String, Option<u64>)>)> {
    resolve_signature_at_depth(type_index, type_information, type_finder, 0)
}

fn resolve_signature_at_depth(
    type_index: TypeIndex,
    type_information: &pdb::TypeInformation<'_>,
    type_finder: &pdb::TypeFinder<'_>,
    depth: usize,
) -> Option<(Option<String>, Vec<(String, Option<u64>)>)> {
    if depth >= MAX_TYPE_DEPTH {
        return None;
    }
    let item = type_finder.find(type_index).ok()?;
    match item.parse().ok()? {
        TypeData::Procedure(proc) => Some((
            proc.return_type.and_then(|index| {
                resolve_symbol_type_name(index, type_information, type_finder, None, None)
            }),
            resolve_argument_list(proc.argument_list, type_information, type_finder),
        )),
        TypeData::MemberFunction(proc) => {
            // `LF_MFUNCTION` keeps `this` out of the argument list, but the
            // function's own symbols list it as the first parameter, and
            // parameter names are matched to these types by position.
            let this = proc.this_pointer_type.map(|index| {
                (
                    resolve_symbol_type_name(index, type_information, type_finder, None, None)
                        .unwrap_or_default(),
                    resolve_type_size_at_depth(index, type_finder, 0),
                )
            });
            let mut parameters: Vec<(String, Option<u64>)> = this.into_iter().collect();
            parameters.extend(resolve_argument_list(
                proc.argument_list,
                type_information,
                type_finder,
            ));
            Some((
                Some(resolve_symbol_type_name(
                    proc.return_type,
                    type_information,
                    type_finder,
                    None,
                    None,
                )?),
                parameters,
            ))
        }
        TypeData::Modifier(modifier) => resolve_signature_at_depth(
            modifier.underlying_type,
            type_information,
            type_finder,
            depth + 1,
        ),
        _ => None,
    }
}

/// Each argument's type name and, when the type records state it, its size
/// in bytes.
fn resolve_argument_list(
    argument_list: TypeIndex,
    type_information: &pdb::TypeInformation<'_>,
    type_finder: &pdb::TypeFinder<'_>,
) -> Vec<(String, Option<u64>)> {
    let Ok(item) = type_finder.find(argument_list) else {
        return Vec::new();
    };
    let Ok(TypeData::ArgumentList(arguments)) = item.parse() else {
        return Vec::new();
    };
    arguments
        .arguments
        .iter()
        .filter_map(|index| {
            let name = resolve_symbol_type_name(*index, type_information, type_finder, None, None)?;
            Some((name, resolve_type_size_at_depth(*index, type_finder, 0)))
        })
        .collect()
}

/// The size in bytes of a value of the type at `type_index`, as the type
/// records state it: a primitive's kind, a pointer's own size, a complete
/// class/union's `size`, an enumeration's underlying type. `None` when the
/// records do not say (forward references, arrays, functions, `void`).
fn resolve_type_size_at_depth(
    type_index: TypeIndex,
    type_finder: &pdb::TypeFinder<'_>,
    depth: usize,
) -> Option<u64> {
    use pdb::{Indirection, PrimitiveKind};
    if depth >= MAX_TYPE_DEPTH {
        return None;
    }
    let item = type_finder.find(type_index).ok()?;
    match item.parse().ok()? {
        TypeData::Primitive(primitive) => {
            if let Some(indirection) = primitive.indirection {
                return match indirection {
                    Indirection::Near16 => Some(2),
                    Indirection::Far16 | Indirection::Huge16 | Indirection::Near32 => Some(4),
                    Indirection::Far32 => Some(6),
                    Indirection::Near64 => Some(8),
                    Indirection::Near128 => Some(16),
                };
            }
            match primitive.kind {
                PrimitiveKind::NoType | PrimitiveKind::Void => None,
                PrimitiveKind::Char
                | PrimitiveKind::UChar
                | PrimitiveKind::RChar
                | PrimitiveKind::I8
                | PrimitiveKind::U8
                | PrimitiveKind::Bool8 => Some(1),
                PrimitiveKind::WChar
                | PrimitiveKind::RChar16
                | PrimitiveKind::Short
                | PrimitiveKind::UShort
                | PrimitiveKind::I16
                | PrimitiveKind::U16
                | PrimitiveKind::F16
                | PrimitiveKind::Bool16 => Some(2),
                PrimitiveKind::RChar32
                | PrimitiveKind::Long
                | PrimitiveKind::ULong
                | PrimitiveKind::I32
                | PrimitiveKind::U32
                | PrimitiveKind::F32
                | PrimitiveKind::F32PP
                | PrimitiveKind::Bool32
                | PrimitiveKind::HRESULT => Some(4),
                PrimitiveKind::F48 => Some(6),
                PrimitiveKind::Quad
                | PrimitiveKind::UQuad
                | PrimitiveKind::I64
                | PrimitiveKind::U64
                | PrimitiveKind::F64
                | PrimitiveKind::Complex32
                | PrimitiveKind::Bool64 => Some(8),
                PrimitiveKind::F80 => Some(10),
                PrimitiveKind::Octa
                | PrimitiveKind::UOcta
                | PrimitiveKind::I128
                | PrimitiveKind::U128
                | PrimitiveKind::F128
                | PrimitiveKind::Complex64 => Some(16),
                PrimitiveKind::Complex80 => Some(20),
                PrimitiveKind::Complex128 => Some(32),
                #[allow(unreachable_patterns)]
                _ => None,
            }
        }
        TypeData::Pointer(pointer) => {
            Some(u64::from(pointer.attributes.size())).filter(|&size| size > 0)
        }
        TypeData::Class(class) if !class.properties.forward_reference() => Some(class.size),
        TypeData::Union(union) if !union.properties.forward_reference() => Some(union.size),
        TypeData::Enumeration(enumeration) => {
            resolve_type_size_at_depth(enumeration.underlying_type, type_finder, depth + 1)
        }
        TypeData::Modifier(modifier) => {
            resolve_type_size_at_depth(modifier.underlying_type, type_finder, depth + 1)
        }
        _ => None,
    }
}

fn resolve_symbol_type_name(
    type_index: TypeIndex,
    type_information: &pdb::TypeInformation<'_>,
    type_finder: &pdb::TypeFinder<'_>,
    _id_information: Option<&pdb::IdInformation<'_>>,
    _id_finder: Option<&pdb::IdFinder<'_>>,
) -> Option<String> {
    resolve_type_name_at_depth(type_index, type_information, type_finder, 0)
}

fn resolve_type_name_at_depth(
    type_index: TypeIndex,
    type_information: &pdb::TypeInformation<'_>,
    type_finder: &pdb::TypeFinder<'_>,
    depth: usize,
) -> Option<String> {
    if depth >= MAX_TYPE_DEPTH {
        return None;
    }
    let item = type_finder.find(type_index).ok()?;
    let data = item.parse().ok()?;
    resolve_type_data_name(data, type_information, type_finder, depth)
}

fn resolve_type_data_name(
    data: TypeData<'_>,
    type_information: &pdb::TypeInformation<'_>,
    type_finder: &pdb::TypeFinder<'_>,
    depth: usize,
) -> Option<String> {
    match data {
        TypeData::Primitive(primitive) => Some(format!("{primitive:?}")),
        TypeData::Class(class) => Some(class.name.to_string().into_owned()),
        TypeData::Enumeration(enumeration) => Some(enumeration.name.to_string().into_owned()),
        TypeData::Union(union) => Some(union.name.to_string().into_owned()),
        TypeData::Pointer(pointer) => {
            let base = resolve_type_name_at_depth(
                pointer.underlying_type,
                type_information,
                type_finder,
                depth + 1,
            )
            .unwrap_or_else(|| "void".to_string());
            Some(format!("{base}*"))
        }
        TypeData::Modifier(modifier) => resolve_type_name_at_depth(
            modifier.underlying_type,
            type_information,
            type_finder,
            depth + 1,
        ),
        TypeData::Array(array) => {
            let base = resolve_type_name_at_depth(
                array.element_type,
                type_information,
                type_finder,
                depth + 1,
            )
            .unwrap_or_else(|| "void".to_string());
            Some(format!("{base}[]"))
        }
        TypeData::Procedure(_) | TypeData::MemberFunction(_) => Some("fn".to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::{DataBuffer, LoadedBinary, LoadedBinaryBuilder};

    fn binary_with_pdb_path_hint(binary_path: &Path, path_hint: &str) -> LoadedBinary {
        LoadedBinaryBuilder::new(
            binary_path.to_string_lossy().into_owned(),
            DataBuffer::Heap(Vec::new()),
        )
        .pdb_debug_info(Some(PdbDebugInfo {
            path_hint: Some(path_hint.to_string()),
            guid_hex: None,
            age: None,
            has_codeview: true,
        }))
        .build()
        .expect("build path-resolution test binary")
    }

    #[test]
    fn an_absolute_pdb_hint_cannot_open_a_file_outside_the_image_directory() {
        let root = fission_util::tempdir::tempdir().expect("tempdir");
        let image_dir = root.path().join("image");
        let outside_dir = root.path().join("outside");
        std::fs::create_dir(&image_dir).expect("create image directory");
        std::fs::create_dir(&outside_dir).expect("create outside directory");

        let binary_path = image_dir.join("sample.exe");
        let outside_pdb = outside_dir.join("renamed.pdb");
        std::fs::write(&outside_pdb, b"not parsed by this resolver test").expect("write PDB");

        let binary = binary_with_pdb_path_hint(&binary_path, &outside_pdb.to_string_lossy());

        assert_eq!(
            resolve_pdb_sidecar_path(binary.inner(), &binary_path),
            None,
            "the CodeView path may name a sibling, not an arbitrary host file"
        );

        let sibling_pdb = image_dir.join("renamed.pdb");
        std::fs::write(&sibling_pdb, b"sibling PDB").expect("write sibling PDB");
        assert_eq!(
            resolve_pdb_sidecar_path(binary.inner(), &binary_path),
            Some(sibling_pdb),
            "a PDB with the hinted filename beside the image remains supported"
        );
    }

    #[test]
    fn a_windows_pdb_hint_uses_its_basename() {
        let root = fission_util::tempdir::tempdir().expect("tempdir");
        let binary_path = root.path().join("sample.exe");
        let sibling_pdb = root.path().join("renamed.pdb");
        std::fs::write(&sibling_pdb, b"sibling PDB").expect("write sibling PDB");
        let binary = binary_with_pdb_path_hint(&binary_path, r"C:\build\release\renamed.pdb");

        assert_eq!(
            resolve_pdb_sidecar_path(binary.inner(), &binary_path),
            Some(sibling_pdb)
        );
    }

    fn debug_record(guid_hex: Option<&str>, age: Option<u32>) -> PdbDebugInfo {
        PdbDebugInfo {
            path_hint: None,
            guid_hex: guid_hex.map(str::to_string),
            age,
            has_codeview: true,
        }
    }

    const GUID: [u8; 16] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x00,
    ];

    #[test]
    fn a_pdb_with_a_different_guid_is_not_the_images_pdb() {
        let image = debug_record(Some("112233445566778899aabbccddeeff00"), Some(1));
        assert!(pdb_identity_matches(Some(&image), GUID, 1));

        let mut other = GUID;
        other[15] ^= 1;
        assert!(
            !pdb_identity_matches(Some(&image), other, 1),
            "a stale PDB with another signature must not name this image's functions"
        );
    }

    #[test]
    fn the_guid_comparison_ignores_case_and_a_missing_guid_is_unchecked() {
        let upper = debug_record(Some("112233445566778899AABBCCDDEEFF00"), None);
        assert!(pdb_identity_matches(Some(&upper), GUID, 0));

        let nb10 = debug_record(None, Some(2));
        assert!(pdb_identity_matches(Some(&nb10), [0; 16], 2));
        assert!(pdb_identity_matches(None, [0; 16], 0));
    }

    #[test]
    fn an_older_pdb_age_is_rejected_and_a_newer_one_accepted() {
        let image = debug_record(Some("112233445566778899aabbccddeeff00"), Some(3));
        assert!(!pdb_identity_matches(Some(&image), GUID, 2));
        assert!(pdb_identity_matches(Some(&image), GUID, 3));
        assert!(pdb_identity_matches(Some(&image), GUID, 4));
    }

    /// Uses the committed `fixtures/x64_pdb_struct_test.exe` and its `.pdb`.
    /// It read a third-party sample from a `samples/` tree no checkout has,
    /// and returned without loading anything.
    #[test]
    fn loads_focused_pdb_function_facts_from_repo_sample() {
        let sample = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/x64_pdb_struct_test.exe");
        let binary = LoadedBinary::from_file(&sample).expect("load the committed PDB fixture");

        assert!(
            binary.inner().pdb_debug_info.is_some(),
            "expected CodeView-backed PDB metadata"
        );
        assert!(
            !binary.pdb_functions.is_empty(),
            "expected focused PDB function facts to load"
        );
        assert!(
            binary
                .pdb_functions
                .values()
                .any(|func| func.return_type.is_some() || !func.params.is_empty()),
            "expected at least one PDB function signature"
        );
    }

    /// Real `S_FRAMEPROC` record bytes for a statically-linked `printf`
    /// wrapper, read via `symbol.raw_bytes()` from a real MSVC-built PDB
    /// (`vendor/binaries/tests/x86_64/windows/fauxware.pdb`, not checked
    /// in) and hardcoded here so the byte-offset/bit-shift parsing has a
    /// ground-truth regression test independent of that large vendored
    /// file's presence. Cross-checked against `llvm-pdbutil dump
    /// --symbols`' own decode of the same record ("size = 80", "bytes of
    /// callee saved registers = 8", "local fp reg = RSP, param fp reg =
    /// RSP") before trusting the byte offsets in `parse_frame_proc`.
    #[test]
    fn parse_frame_proc_matches_llvm_pdbutil_decode() {
        let raw_bytes: [u8; 30] = [
            0x12, 0x10, 0x50, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x42, 0x11, 0x10,
            0x00, 0x00,
        ];
        let info = parse_frame_proc(&raw_bytes, Some(pdb_registers::CodeViewRegisters::Amd64))
            .expect("parse real S_FRAMEPROC bytes");
        assert_eq!(info.total_frame_bytes, 80);
        assert_eq!(info.local_fp_reg, Some("rsp"));
        assert_eq!(info.param_fp_reg, Some("rsp"));
    }

    /// Real, observed case from the same `printf` wrapper (RSP-relative,
    /// no separate frame pointer -- the common x64 shape): `_Format`
    /// (offset 96) is genuinely the function's one declared parameter;
    /// `_Result` (offset 32, below the frame's own 80-byte size) is a
    /// compiler-synthesized local accumulator, not a parameter, despite
    /// both being plain `S_REGREL32` symbols with no other distinguishing
    /// flag.
    #[test]
    fn classify_register_relative_uses_frame_size_when_registers_match() {
        let info = FrameProcInfo {
            total_frame_bytes: 80,
            param_fp_reg: Some("rsp"),
            local_fp_reg: Some("rsp"),
        };
        assert!(matches!(
            classify_register_relative(Some(&info), true, "rsp", 96),
            VariableRole::Param
        ));
        assert!(matches!(
            classify_register_relative(Some(&info), true, "rsp", 32),
            VariableRole::Local
        ));
    }

    /// A frame-pointer-anchored frame (`push ebp; mov ebp, esp`): the saved
    /// frame pointer and the return address sit at `[ebp]` and `[ebp + ptr]`,
    /// so the incoming parameters start at `[ebp + 2 * ptr]` and the locals
    /// are at negative offsets -- whatever the size of the frame. The
    /// stack-pointer formula (`frame size + ptr`) put every parameter of a
    /// function that has locals below its threshold, i.e. among the locals.
    #[test]
    fn classify_register_relative_frame_pointer_frames_split_at_the_return_address() {
        // 32-bit: both the parameter and local registers are EBP.
        let x86 = FrameProcInfo {
            total_frame_bytes: 48,
            param_fp_reg: Some("ebp"),
            local_fp_reg: Some("ebp"),
        };
        for (offset, role) in [(8, "param"), (12, "param"), (-4, "local"), (-48, "local")] {
            let got = classify_register_relative(Some(&x86), false, "ebp", offset);
            assert_eq!(
                matches!(got, VariableRole::Param),
                role == "param",
                "[ebp{offset:+}] should be a {role}, got param={}",
                matches!(got, VariableRole::Param)
            );
        }
        // 64-bit: the frame pointer is `fbp` (RBP).
        let x64 = FrameProcInfo {
            total_frame_bytes: 48,
            param_fp_reg: Some("fbp"),
            local_fp_reg: Some("fbp"),
        };
        for (offset, role) in [(16, "param"), (24, "param"), (-8, "local"), (-40, "local")] {
            let got = classify_register_relative(Some(&x64), true, "fbp", offset);
            assert_eq!(
                matches!(got, VariableRole::Param),
                role == "param",
                "[fbp{offset:+}] should be a {role}, got param={}",
                matches!(got, VariableRole::Param)
            );
        }
    }

    /// The control: a frame without a frame pointer keeps the frame-size
    /// split (the printf-wrapper case above), at a size where it differs from
    /// the frame-pointer split.
    #[test]
    fn classify_register_relative_stack_pointer_frames_still_use_the_frame_size() {
        let info = FrameProcInfo {
            total_frame_bytes: 48,
            param_fp_reg: Some("rsp"),
            local_fp_reg: Some("rsp"),
        };
        // 16 would be a parameter under the frame-pointer split; here it is
        // inside the 48-byte frame.
        assert!(matches!(
            classify_register_relative(Some(&info), true, "rsp", 16),
            VariableRole::Local
        ));
        assert!(matches!(
            classify_register_relative(Some(&info), true, "rsp", 56),
            VariableRole::Param
        ));
    }

    #[test]
    fn classify_register_relative_uses_register_identity_when_they_differ() {
        let info = FrameProcInfo {
            total_frame_bytes: 40,
            param_fp_reg: Some("rbp"),
            local_fp_reg: Some("fbp"),
        };
        // Different registers for param vs. local: the register alone
        // decides, regardless of offset -- a "local" register reference at
        // a large offset must not be misread as a parameter.
        assert!(matches!(
            classify_register_relative(Some(&info), true, "rbp", 8),
            VariableRole::Param
        ));
        assert!(matches!(
            classify_register_relative(Some(&info), true, "fbp", 200),
            VariableRole::Local
        ));
    }

    #[test]
    fn classify_register_relative_is_unknown_without_frame_info() {
        assert!(matches!(
            classify_register_relative(None, true, "rsp", 96),
            VariableRole::Unknown
        ));
    }

    /// `fixtures/x64_pdb_struct_test.{exe,pdb}`: `clang-cl --target=
    /// x86_64-pc-windows-msvc /Zi /Od /GS- /c` + `lld-link /DEBUG`, from a
    /// source with `struct Point { int x; int y; long long z; };`. Small
    /// (2.5KB exe, 72KB pdb) and self-contained (`/nodefaultlib`, a custom
    /// `mainCRTStartup` entry point -- no CRT/Windows SDK needed to link),
    /// unlike the much larger real MSVC fauxware sample used above.
    /// clang-cl's own CodeView backend emits `S_LOCAL`/`S_DEFRANGE_*` for
    /// every local (not `S_REGREL32` -- a different compiler, a different
    /// choice, confirmed via `llvm-pdbutil dump --symbols`), so this
    /// exercises struct/class *type* extraction specifically, not
    /// `classify_register_relative` (covered above with real MSVC bytes
    /// instead, since type records are the same format regardless of which
    /// compiler's *symbol* encoding style produced them).
    #[test]
    fn analyze_pdb_extracts_real_struct_layout() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/x64_pdb_struct_test.exe");
        assert!(path.is_file(), "missing fixture {}", path.display());
        let binary = LoadedBinary::from_file(&path).expect("load struct test PE");

        assert!(
            binary.inner().pdb_debug_info.is_some(),
            "expected CodeView-backed PDB metadata"
        );
        let point = binary
            .inferred_types
            .iter()
            .find(|t| t.name == "Point")
            .unwrap_or_else(|| {
                panic!("expected a \"Point\" struct in {:?}", binary.inferred_types)
            });
        assert_eq!(point.kind, "struct");
        assert_eq!(point.size, 16);

        let field = |name: &str| {
            point
                .fields
                .iter()
                .find(|f| f.name == name)
                .unwrap_or_else(|| panic!("expected field {name} in {:?}", point.fields))
        };
        assert_eq!(field("x").offset, 0);
        assert_eq!(field("y").offset, 4);
        assert_eq!(field("z").offset, 8);
    }

    /// `Widget::scale(int factor, long bias)` from
    /// `fixtures/x64_pdb_method_test.cpp`. Its CodeView type keeps `this`
    /// out of the argument list, but the function's own symbols list `this`
    /// as the first parameter, and parameter names are matched to types by
    /// position: leaving `this` out of the types gave `this` the type `int`,
    /// `factor` the type `long`, and `bias` none.
    #[test]
    fn a_member_function_has_this_as_its_first_parameter() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/x64_pdb_method_test.exe");
        let binary = LoadedBinary::from_file(&path).expect("load PDB method fixture");
        let scale = binary
            .pdb_functions
            .values()
            .find(|function| function.name.contains("scale"))
            .unwrap_or_else(|| panic!("no `scale` in {:?}", binary.pdb_functions));
        let params: Vec<(&str, &str)> = scale
            .params
            .iter()
            .map(|param| (param.name.as_str(), param.type_name.as_str()))
            .collect();
        assert_eq!(params.len(), 3, "{params:?}");
        assert_eq!(params[0].0, "this");
        assert!(params[0].1.contains("Widget"), "{params:?}");
        assert!(params[0].1.ends_with('*'), "{params:?}");
        assert_eq!(params[1].0, "factor");
        assert!(
            params[1].1.contains("I32") || params[1].1.contains("Int"),
            "{params:?}"
        );
        assert_eq!(params[2].0, "bias");
        assert!(!params[2].1.is_empty(), "{params:?}");

        // The control: a free function's signature is unchanged.
        let entry = binary
            .pdb_functions
            .values()
            .find(|function| function.name == "entry")
            .expect("entry");
        assert!(entry.params.is_empty(), "{:?}", entry.params);
    }

    /// Parameters carry the size their type records state, so a caller can
    /// tell a slot-sized argument from a wide one without parsing the
    /// printed type name (`PrimitiveType { kind: Long, .. }` matches no C
    /// spelling). `this` and `Point *` are the image's 8-byte pointers;
    /// `int` and MSVC `long` are 4 bytes.
    #[test]
    fn parameters_carry_the_byte_size_their_type_records_state() {
        let sizes = |exe: &str, function: &str| -> Vec<(String, Option<u64>)> {
            let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("fixtures")
                .join(exe);
            let binary = LoadedBinary::from_file(&path).expect("load PDB fixture");
            let info = binary
                .pdb_functions
                .values()
                .find(|info| info.name.contains(function))
                .unwrap_or_else(|| panic!("no `{function}` in {exe}"));
            info.params
                .iter()
                .map(|param| (param.name.clone(), param.byte_size))
                .collect()
        };
        let named = |pairs: &[(&str, u64)]| -> Vec<(String, Option<u64>)> {
            pairs
                .iter()
                .map(|(name, size)| (name.to_string(), Some(*size)))
                .collect()
        };
        assert_eq!(
            sizes("x64_pdb_method_test.exe", "scale"),
            named(&[("this", 8), ("factor", 4), ("bias", 4)])
        );
        assert_eq!(
            sizes("x64_pdb_struct_test.exe", "add"),
            named(&[("a", 4), ("b", 4), ("p", 8)])
        );
    }

    /// A frame of nearly 4 GiB: `i32::MAX + pointer_size` overflowed, and in
    /// release the wrapped, negative threshold made every slot a parameter.
    #[test]
    fn classify_register_relative_survives_a_frame_size_near_the_limit() {
        for total_frame_bytes in [u32::MAX, i32::MAX as u32, i32::MAX as u32 - 4] {
            let info = FrameProcInfo {
                total_frame_bytes,
                param_fp_reg: Some("rsp"),
                local_fp_reg: Some("rsp"),
            };
            assert!(
                matches!(
                    classify_register_relative(Some(&info), true, "rsp", 32),
                    VariableRole::Local
                ),
                "frame {total_frame_bytes:#x}: offset 32 is a local"
            );
            assert!(
                matches!(
                    classify_register_relative(Some(&info), true, "rsp", i32::MAX),
                    VariableRole::Local
                ),
                "frame {total_frame_bytes:#x}: no offset reaches past it"
            );
        }
    }

    /// The method fixture's PDB with the `this` pointer record (type 0x1001,
    /// an `LF_POINTER` at file offset 0x7064) pointing at itself. Following
    /// it recursed until the stack overflowed; with a depth bound the load
    /// finishes and `this` simply has no resolvable pointee.
    #[test]
    fn a_pointer_type_that_points_at_itself_is_not_followed_forever() {
        const THIS_POINTER_RECORD: usize = 0x7064;
        const LF_POINTER: u16 = 0x1002;

        let testdata = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures");
        let dir = fission_util::tempdir::tempdir().expect("tempdir");
        let exe = dir.path().join("x64_pdb_method_test.exe");
        std::fs::copy(testdata.join("x64_pdb_method_test.exe"), &exe).expect("copy exe");
        let mut pdb = std::fs::read(testdata.join("x64_pdb_method_test.pdb")).expect("read pdb");
        let kind = u16::from_le_bytes([pdb[THIS_POINTER_RECORD + 2], pdb[THIS_POINTER_RECORD + 3]]);
        assert_eq!(kind, LF_POINTER, "the fixture's record moved");
        let underlying = THIS_POINTER_RECORD + 4;
        assert_eq!(
            u32::from_le_bytes(pdb[underlying..underlying + 4].try_into().unwrap()),
            0x1000,
            "the fixture's pointer no longer names `Widget`"
        );
        pdb[underlying..underlying + 4].copy_from_slice(&0x1001u32.to_le_bytes());
        std::fs::write(dir.path().join("x64_pdb_method_test.pdb"), &pdb).expect("write pdb");

        let binary = LoadedBinary::from_file(&exe).expect("load");
        let scale = binary
            .pdb_functions
            .values()
            .find(|function| function.name.contains("scale"))
            .expect("the PDB was still read");
        let names: Vec<&str> = scale.params.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["this", "factor", "bias"]);
    }
}
