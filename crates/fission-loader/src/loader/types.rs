use rkyv::{Archive, Deserialize, Serialize};
use std::sync::Arc;

use super::dwarf::{DwarfFunctionTypeInfo, DwarfPointerTypeInfo};

// Re-export common types from fission-core to maintain API compatibility
pub use fission_core::architecture::{
    ArchitectureDescriptor, BinaryLoadSpec, LanguageCompilerSpecPair,
};
pub use fission_core::common::types::{FunctionInfo, SectionInfo};

/// `FunctionInfo::origin` of the function a record file's start-address record
/// names.
pub(crate) const START_ADDRESS_RECORD_ORIGIN: &str = "start-address-record";

#[path = "types/builder.rs"]
mod builder_methods;
#[path = "types/discovery.rs"]
mod discovery;
#[path = "types/fingerprint.rs"]
mod fingerprint;
#[path = "types/patching.rs"]
mod patching;
#[path = "types/storage_token.rs"]
mod storage_token;
pub use storage_token::LoadedBinaryStorageToken;
#[path = "types/query.rs"]
mod query;
#[path = "types/string_utils.rs"]
mod string_utils;
pub use string_utils::{extract_cstring, extract_fixed_string};

// ============================================================================
// rkyv Wrappers for Arc<T> types (COW optimization)
// ============================================================================

/// The bytes of a loaded binary, owned in memory.
///
/// `LoadedBinary::from_file` reads the whole file instead of memory-mapping it:
/// a mapping turns a file truncated by another process into SIGBUS on the next
/// read past the new end, and an in-place rewrite changes bytes behind a live
/// `&[u8]`. The price is that a file is resident in full while it is loaded.
#[derive(Debug, Clone)]
pub enum DataBuffer {
    Heap(Vec<u8>),
}

impl DataBuffer {
    /// Get the content as a byte slice
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Heap(v) => v.as_slice(),
        }
    }

    /// The owned bytes, mutable.
    pub fn to_mut_vec(&mut self) -> &mut Vec<u8> {
        match self {
            Self::Heap(v) => v,
        }
    }
}

impl rkyv::Archive for DataBuffer {
    type Archived = ();
    type Resolver = ();
    #[inline]
    fn resolve(&self, _resolver: Self::Resolver, _out: rkyv::Place<Self::Archived>) {}
}

impl<S: rkyv::rancor::Fallible + rkyv::ser::Writer + ?Sized> rkyv::Serialize<S> for DataBuffer {
    #[inline]
    fn serialize(&self, _serializer: &mut S) -> std::result::Result<Self::Resolver, S::Error> {
        Ok(())
    }
}

impl<D: rkyv::rancor::Fallible + ?Sized> rkyv::Deserialize<DataBuffer, D> for () {
    #[inline]
    fn deserialize(&self, _deserializer: &mut D) -> std::result::Result<DataBuffer, D::Error> {
        unreachable!("DataBuffer should be deserialized via ArcDataWrapper")
    }
}

/// Custom rkyv wrapper for `Arc<DataBuffer>` that serializes as `Vec<u8>`.
pub struct ArcDataWrapper;

impl rkyv::with::ArchiveWith<Arc<DataBuffer>> for ArcDataWrapper {
    type Archived = rkyv::vec::ArchivedVec<u8>;
    type Resolver = rkyv::vec::VecResolver;

    #[inline]
    fn resolve_with(
        field: &Arc<DataBuffer>,
        resolver: Self::Resolver,
        out: rkyv::Place<Self::Archived>,
    ) {
        rkyv::vec::ArchivedVec::resolve_from_slice(field.as_slice(), resolver, out);
    }
}

impl<S: rkyv::rancor::Fallible + rkyv::ser::Allocator + rkyv::ser::Writer + ?Sized>
    rkyv::with::SerializeWith<Arc<DataBuffer>, S> for ArcDataWrapper
{
    fn serialize_with(
        field: &Arc<DataBuffer>,
        serializer: &mut S,
    ) -> std::result::Result<Self::Resolver, S::Error> {
        rkyv::vec::ArchivedVec::serialize_from_slice(field.as_slice(), serializer)
    }
}

impl<D: rkyv::rancor::Fallible + ?Sized>
    rkyv::with::DeserializeWith<rkyv::vec::ArchivedVec<u8>, Arc<DataBuffer>, D> for ArcDataWrapper
{
    fn deserialize_with(
        field: &rkyv::vec::ArchivedVec<u8>,
        _deserializer: &mut D,
    ) -> std::result::Result<Arc<DataBuffer>, D::Error> {
        let vec: Vec<u8> = field.as_slice().to_vec();
        Ok(Arc::new(DataBuffer::Heap(vec)))
    }
}

/// rkyv wrapper for `Arc<Vec<FunctionInfo>>` - functions list
pub struct ArcFunctionsWrapper;

/// rkyv wrapper for `Arc<Vec<SectionInfo>>` - sections list  
pub struct ArcSectionsWrapper;

/// rkyv wrapper for `Arc<HashMap<u64, String>>` - symbol maps
pub struct ArcSymbolMapWrapper;

/// Information about an inferred field in a type
#[derive(Debug, Clone, Archive, Deserialize, Serialize)]
pub struct InferredFieldInfo {
    /// Field name (or enumerator name, for `InferredTypeInfo::kind == "enum"`)
    pub name: String,
    /// Field type (may be mangled or simplified); for an enum entry, the
    /// enclosing enum's own name
    pub type_name: String,
    /// Offset from struct base; for an enum entry, the enumerator's
    /// constant value instead (`i64::as u32`, so a negative value wraps --
    /// there's no dedicated "value" slot, see `DwarfAnalyzer::extract_enum_info`)
    pub offset: u32,
    /// Size in bytes (0 if unknown); for an enum entry, the enum's own byte size
    pub size: u32,
}

/// A function signature somebody chose, as opposed to one that was inferred.
///
/// Rides on the binary for the same reason a chosen *name* does: every
/// consumer already reads this object, so a decision applied here reaches the
/// decompiler, the listing and the disassembler without any of them learning
/// about where decisions are stored. See `fission-project`.
///
/// Types are plain strings, not a parsed type graph. What a person writes is
/// `char *` or `struct stat *`, and the layers below already take type
/// *names* -- `NirFunctionHints` is `HashMap<usize, String>` -- so parsing
/// here would only mean rendering it back again.
#[derive(Debug, Clone, Default, Archive, Deserialize, Serialize)]
pub struct UserSignature {
    /// Return type, e.g. `int`. `None` leaves whatever was inferred.
    pub return_type: Option<String>,
    /// Parameter types by position.
    pub param_types: Vec<String>,
    /// Parameter names by position, where one was given.
    pub param_names: Vec<String>,
}

/// A watchpoint registered by a user project.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Archive, Deserialize, Serialize)]
pub struct UserWatchpoint {
    pub address: u64,
    pub size: u64,
    pub on_read: bool,
    pub on_write: bool,
}

/// Information about an inferred type (class/struct) from metadata
#[derive(Debug, Clone, Archive, Deserialize, Serialize)]
pub struct InferredTypeInfo {
    /// Type name (demangled if possible)
    pub name: String,
    /// Mangled name (for lookup)
    pub mangled_name: String,
    /// Kind of type (class, struct, enum)
    pub kind: String,
    /// Which analysis recovered it: `cpp_rtti`, `dwarf`, `pdb`, `go`,
    /// `rust_vtable`, `objc`, `swift`, `pe_header`, `elf_header`,
    /// `te_header`, `mz_header`, or `user_sidecar`. Two analyses can name the same kind
    /// (`Struct` from Go and from Swift), so the kind alone cannot say how
    /// far to trust a type.
    pub source: String,
    /// Fields in this type
    pub fields: Vec<InferredFieldInfo>,
    /// Total size of type (0 if unknown)
    pub size: u32,
    /// Associated metadata address (if any)
    pub metadata_address: u64,
    /// Virtual-function tables recovered for this type (C++ RTTI only; empty
    /// for every other source). One entry per vtable that points at the
    /// type's Complete Object Locator, so a class with several bases can own
    /// several.
    pub vtables: Vec<InferredVtable>,
    /// Direct and indirect base classes in the order the compiler listed
    /// them (C++ RTTI only). The class itself is not included.
    pub bases: Vec<InferredBase>,
}

/// One virtual-function table recovered from MSVC RTTI.
#[derive(Debug, Clone, PartialEq, Eq, Archive, Deserialize, Serialize)]
pub struct InferredVtable {
    /// Address of slot 0 (the word after the COL pointer), not of the COL
    /// pointer itself.
    pub address: u64,
    /// `this` displacement of the sub-object this vtable serves, from the
    /// COL's `offset` field. 0 for the primary vtable.
    pub offset: u32,
    /// Address of the Complete Object Locator that names this vtable.
    pub col_address: u64,
    /// Slot targets in order, up to the first word that is not a pointer into
    /// an executable section. Never contains a null.
    pub entries: Vec<u64>,
}

/// One base class named by a class hierarchy descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Archive, Deserialize, Serialize)]
pub struct InferredBase {
    /// Demangled class name, or the raw type-descriptor name when it does not
    /// demangle.
    pub name: String,
    /// Address of the base's `std::type_info` type descriptor (`??_R0`).
    pub type_descriptor: u64,
    /// Offset of the base sub-object inside the derived object (`mdisp`).
    pub member_displacement: i32,
    /// Offset of the vbtable pointer for a virtual base, or -1 (`pdisp`).
    pub vbtable_displacement: i32,
    /// Offset inside the vbtable for a virtual base (`vdisp`).
    pub vbtable_offset: i32,
    /// Number of bases this base itself contributes to the array.
    pub num_contained_bases: u32,
    /// `BCD_*` attribute word of the base class descriptor.
    pub attributes: u32,
    /// True when the class derives from this base directly. The hierarchy
    /// array is flattened, so an indirect base appears in it too; the
    /// directs are the ones left after skipping each base's contained bases.
    pub direct: bool,
}

// ============================================================================
// DWARF Debug Information Types
// ============================================================================

/// Location of a variable extracted from DWARF DW_AT_location
#[derive(Debug, Clone)]
pub enum DwarfLocation {
    /// Stack offset relative to frame base (DW_OP_fbreg)
    StackOffset(i64),
    /// CPU register (DW_OP_reg*)
    Register(String),
    /// Complex or unparsed location expression
    Unknown,
}

/// Parameter information extracted from DWARF DW_TAG_formal_parameter
#[derive(Debug, Clone)]
pub struct DwarfParamInfo {
    /// Parameter name from DW_AT_name
    pub name: String,
    /// Type name resolved from DW_AT_type
    pub type_name: String,
    /// Parameter location (register or stack)
    pub location: DwarfLocation,
    /// Bytes the parameter's type occupies when passed by value: the
    /// `DW_AT_byte_size` reached through typedefs and qualifiers, the address
    /// size for a pointer, reference or array. `None` when the chain ends
    /// without a size.
    pub byte_size: Option<u64>,
}

/// Local variable information from DWARF DW_TAG_variable
#[derive(Debug, Clone)]
pub struct DwarfLocalVar {
    /// Variable name from DW_AT_name
    pub name: String,
    /// Type name resolved from DW_AT_type
    pub type_name: String,
    /// Variable location
    pub location: DwarfLocation,
    /// PC range `(low_pc, high_pc)` of the innermost `DW_TAG_lexical_block`
    /// this variable is declared in, or `None` when it's declared directly
    /// under the function (not nested in any block). Distinguishes shadowed
    /// same-named locals in sibling/nested blocks -- without it, e.g. three
    /// C variables all named `total` in three nested blocks collapse into
    /// three indistinguishable `DwarfLocalVar` entries with no way to tell
    /// which one is live at a given address.
    pub scope: Option<(u64, u64)>,
}

/// Function information extracted from DWARF DW_TAG_subprogram
#[derive(Debug, Clone)]
pub struct DwarfFunctionInfo {
    /// Function address (DW_AT_low_pc)
    pub address: u64,
    /// Function name (DW_AT_name or DW_AT_linkage_name)
    pub name: String,
    /// Return type resolved from DW_AT_type
    pub return_type: Option<String>,
    /// Parameters in declaration order
    pub params: Vec<DwarfParamInfo>,
    /// Whether the declaration has `...` after its fixed parameters.
    ///
    /// For DWARF this is `DW_TAG_unspecified_parameters`; formats that do not
    /// expose that declaration fact leave it false rather than inferring it
    /// from observed call sites.
    pub variadic: bool,
    /// Local variables
    pub local_vars: Vec<DwarfLocalVar>,
    /// Frame-base expression used by `DW_OP_fbreg` locations in this
    /// subprogram.  A stack offset is not self-describing: the same offset
    /// has a different address when it is relative to the call-frame address
    /// versus a concrete frame register.
    pub frame_base: DwarfFrameBase,
    /// Function body size when known from debug info (high_pc - low_pc).
    pub size: u64,
}

/// The small subset of `DW_AT_frame_base` expressions needed to interpret
/// fixed `DW_OP_fbreg` locations safely.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DwarfFrameBase {
    /// No single supported frame-base expression was available.
    #[default]
    Unknown,
    /// The frame base is a concrete target register.
    Register(u64),
    /// The frame base is `DW_OP_call_frame_cfa`.
    CallFrameCfa,
}

pub type PdbParamInfo = DwarfParamInfo;
pub type PdbLocalVar = DwarfLocalVar;
pub type PdbFunctionInfo = DwarfFunctionInfo;

/// One row of the `.debug_line` line-number matrix: the source file/line
/// that a machine address maps to. Rows mark the *start* of a run of
/// instructions attributed to that line — see [`LoadedBinary::line_for_address`]
/// for the "nearest preceding row" lookup convention this implies.
#[derive(Debug, Clone)]
pub struct DwarfLineRow {
    /// Machine address this row begins at.
    pub address: u64,
    /// Source file name (leaf name only, not joined with its DWARF
    /// include-directory entry).
    pub file: String,
    /// 1-based source line number, or 0 for a marker: the end of a
    /// line-program sequence, or instructions the producer marked as having
    /// no source line. A marker ends the reach of the row before it.
    pub line: u32,
}

impl DwarfLineRow {
    /// A marker at `address` from which no source line applies.
    pub fn unattributed(address: u64) -> Self {
        Self {
            address,
            file: String::new(),
            line: 0,
        }
    }
}

/// Loader evidence for an address that may be a function entry but still
/// requires instruction-level validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionCandidateInfo {
    pub address: u64,
    pub name: String,
    pub origin: String,
    pub source_section: Option<String>,
}

/// A named symbol recovered directly from a binary format's symbol table.
///
/// Function symbols continue to use [`FunctionInfo`]. This inventory preserves
/// non-function labels without misclassifying executable labels as global data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Archive, Deserialize, Serialize)]
pub enum LoaderSymbolKind {
    CodeLabel,
    Data,
    /// An export implemented in another module: the address is that of the
    /// forwarder string (`OTHERDLL.Function`), which names where it lives.
    /// Not code, so never a function of this image.
    ExportForwarder,
    /// Another name of a function entry: the address is a function's, whose
    /// [`FunctionInfo`] carries the first name the symbol table gave it.
    /// glibc names one routine three or four times (`strlen`, `__GI_strlen`,
    /// an ifunc variant); code inside the library calls the hidden alias, so
    /// resolving a call by name needs all of them. `exported` is the alias's
    /// own binding: whether another object can link against it.
    FunctionAlias {
        exported: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Archive, Deserialize, Serialize)]
pub struct LoaderSymbolInfo {
    pub address: u64,
    pub name: String,
    pub kind: LoaderSymbolKind,
    pub origin: String,
}

/// The index space a constant-pool token is looked up in. A class file has
/// one pool; a DEX file has one table per kind of item, so the same number
/// means a different thing in each (`string_ids[3]` is not `method_ids[3]`).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Archive,
    Deserialize,
    Serialize,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PoolSpace {
    /// The `constant_pool` of a Java class file.
    ClassFilePool,
    DexStrings,
    DexTypes,
    DexFields,
    DexMethods,
}

/// What a constant-pool entry is. The names are the format's own; no mapping
/// to a SLEIGH `cpool` tag is made here (that table belongs to the language).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Archive,
    Deserialize,
    Serialize,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PoolKind {
    /// `CONSTANT_Class`, or a DEX `type_ids` item.
    Class,
    /// `CONSTANT_Fieldref`, or a DEX `field_ids` item.
    Field,
    /// `CONSTANT_Methodref`, or a DEX `method_ids` item.
    Method,
    /// `CONSTANT_InterfaceMethodref`.
    InterfaceMethod,
    /// `CONSTANT_String`, or a DEX `string_ids` item.
    String,
    Integer,
    Long,
    Float,
    Double,
    MethodHandle,
    MethodType,
    /// `CONSTANT_Dynamic`.
    Dynamic,
    /// `CONSTANT_InvokeDynamic`.
    InvokeDynamic,
}

/// A literal a pool entry holds. Floating-point values are kept as their bit
/// patterns so a NaN payload survives and the type stays `Eq`.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    Archive,
    Deserialize,
    Serialize,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PoolConstant {
    Int(i32),
    Long(i64),
    Float(u32),
    Double(u64),
    /// The full text; the display form in `relocation_symbols` truncates.
    String(String),
}

/// One constant-pool entry that an instruction refers to, as the file stores
/// it: the typed counterpart of the text in `relocation_symbols`.
///
/// Names and descriptors are the raw strings of the file (`java/io/PrintStream`,
/// `(Ljava/lang/String;)V`, `Ljava/lang/String;`), not the dotted display
/// form, so a record can be compared with `javap -v` / `dexdump` unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Archive, Deserialize, Serialize)]
pub struct PoolRecord {
    pub space: PoolSpace,
    /// The index an instruction carries (`ldc #5`, `invoke-static meth@12`).
    pub token: u32,
    pub kind: PoolKind,
    /// Declaring class (member kinds only).
    pub owner: Option<String>,
    /// Member name, or a class name / descriptor for `Class`.
    pub name: Option<String>,
    /// Member descriptor: field type, or method `(params)return`.
    pub descriptor: Option<String>,
    pub value: Option<PoolConstant>,
}

#[derive(Debug, Clone, Archive, Deserialize, Serialize)]
pub struct PdbDebugInfo {
    pub path_hint: Option<String>,
    pub guid_hex: Option<String>,
    pub age: Option<u32>,
    pub has_codeview: bool,
}

#[derive(Debug, Clone, Archive, Deserialize, Serialize)]
pub struct RelocationEntry {
    pub address: u64,
    pub r_type: u32,
    pub size: u8,
    pub addend: i64,
    pub symbol_name: Option<String>,
    /// Where the referenced symbol is defined, when the relocation names one
    /// that is defined in this binary. Two symbols can share a name (static
    /// functions in different files); the name alone cannot say which one a
    /// relocation means, the symbol-table index it carried can, and this is
    /// that index resolved to an address.
    pub symbol_address: Option<u64>,
}

#[derive(Debug, Clone, Archive, Deserialize, Serialize)]
pub struct RichHeaderRecord {
    pub comp_id: u32,
    pub build_number: u16,
    pub product_id: u16,
    pub count: u32,
}

/// Inner data structure containing all binary information.
/// This is wrapped in Arc for O(1) cloning with COW semantics.
#[derive(Debug, Clone, Archive, Deserialize, Serialize)]
pub struct LoadedBinaryInner {
    /// Original file path
    pub path: String,
    /// Binary data hash (Blake3) for caching and identification
    pub hash: String,
    /// Raw bytes of the file (COW enabled ArcDataBuffer)
    #[rkyv(with = ArcDataWrapper)]
    pub data: Arc<DataBuffer>,
    /// Legacy Ghidra language ID projection (e.g., "x86:LE:64:default").
    ///
    /// New code should prefer `load_spec.pair.language_id`.
    pub arch_spec: String,
    /// Canonical Ghidra-style load spec selected from authoritative format metadata.
    pub load_spec: Option<BinaryLoadSpec>,
    /// Architecture facts used to choose `load_spec`.
    pub architecture: Option<ArchitectureDescriptor>,
    /// Entry point address
    pub entry_point: u64,
    /// Image base address
    pub image_base: u64,
    /// All discovered functions (kept sorted by address for efficient access)
    pub functions: Vec<FunctionInfo>,
    /// All sections
    pub sections: Vec<SectionInfo>,
    /// Is this a 64-bit binary?
    pub is_64bit: bool,
    /// Binary format (PE, ELF, Mach-O)
    pub format: String,
    /// IAT address to symbol name mapping for decompiler output
    pub iat_symbols: std::collections::HashMap<u64, String>,
    /// Global data symbol mapping (address -> name) for decompiler output
    pub global_symbols: std::collections::HashMap<u64, String>,
    /// Global data symbol byte sizes when object metadata provides them.
    pub global_symbol_sizes: std::collections::HashMap<u64, u64>,
    /// Non-function symbols recovered from binary-format symbol tables.
    pub loader_symbols: Vec<LoaderSymbolInfo>,
    /// Function signatures somebody chose, by entry point. Empty unless an
    /// analysis database supplied them; see `fission-project`.
    #[rkyv(with = rkyv::with::AsVec)]
    pub user_signatures: std::collections::HashMap<u64, UserSignature>,
    /// User comments from project file keyed by address.
    #[rkyv(with = rkyv::with::AsVec)]
    pub user_comments: std::collections::HashMap<u64, String>,
    /// User breakpoints from project file.
    pub user_breakpoints: Vec<u64>,
    /// User watchpoints from project file.
    pub user_watchpoints: Vec<UserWatchpoint>,
    /// Relocation use-site mapping (instruction/data address -> referenced symbol name).
    pub relocation_symbols: std::collections::HashMap<u64, String>,
    /// Constant-pool entries (class file, DEX) that instructions refer to,
    /// ordered by `(space, token)`. Empty for every other format.
    pub pool_records: Vec<PoolRecord>,
    /// Index of functions by address for O(1) lookup
    pub function_addr_index: std::collections::HashMap<u64, usize>,
    /// Index of functions by name for O(1) lookup
    pub function_name_index: std::collections::HashMap<String, usize>,
    /// Flag indicating functions are sorted by address
    pub functions_sorted: bool,
    /// Inferred types from metadata analysis (Swift, Go, etc.)
    pub inferred_types: Vec<InferredTypeInfo>,
    /// String literals from .rdata/.rodata (address → content) for decompiler inlining
    pub string_map: std::collections::HashMap<u64, String>,
    /// PE CodeView / RSDS-backed PDB source metadata when present.
    pub pdb_debug_info: Option<PdbDebugInfo>,
    /// Structured relocation database.
    pub relocations: Vec<RelocationEntry>,
    /// MSVC Rich Header records if present.
    pub rich_header_records: Option<Vec<RichHeaderRecord>>,
    /// ELF symbol versioning (address -> version name).
    pub symbol_versions: std::collections::HashMap<u64, String>,
    /// ELF symbol versioning by symbol name (symbol name -> version name).
    pub symbol_version_names: std::collections::HashMap<String, String>,
    /// COFF/PE label addresses (for example MingW `.l_startw`) used as CFG block leaders.
    pub cfg_label_leaders: Vec<u64>,
    /// Entry addresses of functions that run in the architecture's low-bit
    /// alternate code mode -- Thumb on ARM -- sorted ascending, with the mode
    /// bit already removed. Function addresses never carry the bit themselves
    /// (symbols and the list output are bytewise addresses), so without this a
    /// decoder cannot tell a Thumb function from an ARM one in an image that
    /// holds both. Filled by loaders from symbol tables and by function
    /// discovery from pattern context; read through
    /// [`LoadedBinary::runs_in_low_bit_mode`].
    pub low_bit_mode_starts: Vec<u64>,
    /// `[start, end)` ranges the object file marks as data inside its code (ELF
    /// `$d` mapping symbols), ascending. Empty when the image carries none.
    pub mapped_data_ranges: Vec<(u64, u64)>,
}

/// Parsed binary information with O(1), allocation-free cloning.
///
/// Every field is an `Arc` or an optional `Arc`. Cloning the wrapper increments
/// a fixed number of reference counts, independent of image and metadata sizes.
/// Writers replace handles or use `Arc::make_mut` for copy-on-write isolation.
/// This guarantee does not extend to mutations of shared metadata.
#[derive(Debug, Clone)]
pub struct LoadedBinary {
    inner: Arc<LoadedBinaryInner>,
    /// DWARF debug information for functions (params, locals, return types).
    /// Keyed by function address for O(1) lookup during post-processing.
    /// Not serialized — rebuilt on each load from debug sections. Shared
    /// with `FactStore::try_from_program` rather than duplicating the table.
    pub dwarf_functions: Arc<std::collections::HashMap<u64, DwarfFunctionInfo>>,
    /// Named DWARF function-pointer typedefs, keyed by source alias.
    /// Not serialized: these are rebuilt from debug sections on each load and
    /// are consumed by project-level declaration rendering.
    pub dwarf_function_types: Arc<std::collections::HashMap<String, DwarfFunctionTypeInfo>>,
    /// Named DWARF pointer typedefs, keyed by source alias. Not serialized:
    /// rebuilt from debug sections on each load and consumed by type recovery.
    pub dwarf_pointer_types: Arc<std::collections::HashMap<String, DwarfPointerTypeInfo>>,
    /// Named DWARF non-pointer, non-function typedef aliases (`name -> target`).
    /// Not serialized: rebuilt from debug sections on each load so rendered C
    /// preserves each typedef's declared underlying type.
    pub dwarf_typedef_aliases: Arc<std::collections::HashMap<String, String>>,
    /// Focused PDB function-level facts (name, return type, params/locals).
    /// Keyed by function address for O(1) lookup during post-processing.
    /// Not serialized — rebuilt on each load from the PDB sidecar when
    /// available. `Arc`-wrapped for the same reason as `dwarf_functions`.
    pub pdb_functions: Arc<std::collections::HashMap<u64, PdbFunctionInfo>>,
    /// Structured compiler/packer/language hints with evidence (not an rkyv snapshot field).
    pub identity_report: Option<Arc<super::identity::BinaryIdentityReport>>,
    /// Packed-binary detection fact for these bytes (see `loader::packers`).
    /// Not serialized; recomputed on each load.
    pub packing: Option<Arc<super::packers::PackingReport>>,
    /// Static VM-protection recognition fact for these bytes (see
    /// `loader::packers::vm`). Not serialized; recomputed on each load.
    pub vm_protection: Option<Arc<super::packers::VmRecognitionReport>>,
    /// Set when these bytes are not the input file but an image Fission
    /// derived from it by static unpacking. Not serialized.
    pub unpacked_from: Option<Arc<super::packers::UnpackProvenance>>,
    /// Go compiler version string detected from the `.go.buildinfo` section (e.g. `"go1.22.3"`).
    /// Not serialized — populated by `GoAnalyzer::detect_go_version` during post-load.
    pub go_version: Option<Arc<str>>,
    /// Ambiguous loader-derived function entries awaiting SLEIGH/static proof.
    /// Not serialized because they are inexpensive format facts rebuilt on load.
    pub function_candidates: Arc<Vec<FunctionCandidateInfo>>,
    /// `.debug_line` address-to-source-line matrix, sorted ascending by
    /// `address` (required by [`LoadedBinary::line_for_address`]'s binary
    /// search). Not serialized — rebuilt on each load from debug sections.
    /// Shared across clones without copying the rows or their file names.
    pub dwarf_lines: Arc<Vec<DwarfLineRow>>,
    /// GCC/Itanium-style C++ exception-handling tables, keyed by the
    /// covered function's start address. Not serialized — rebuilt on each
    /// load. Populated from ELF's `.eh_frame`/`.gcc_except_table` (see
    /// `elf::lsda::analyze_eh_lsda`) or, for a mingw-w64-`g++`-compiled PE,
    /// from `.pdata`/`.xdata` (see `pe::seh::analyze_seh_lsda`) — both
    /// produce the same [`super::gcc_lsda::LsdaInfo`] shape.
    pub eh_lsda: Arc<std::collections::HashMap<u64, super::gcc_lsda::LsdaInfo>>,
    /// A separately-loaded companion binary holding this binary's *real*
    /// DWARF sections, resolved via `.gnu_debuglink`/`.note.gnu.build-id`
    /// when this binary is itself stripped of debug info (the standard
    /// distro `-dbgsym`/`debuginfo` packaging split, and the local
    /// `objcopy --only-keep-debug` workflow). Not serialized — rebuilt on
    /// each load. See `dwarf::external::resolve_external_debug_binary`;
    /// `DwarfAnalyzer` prefers this binary's sections/bytes over the
    /// primary binary's own (empty) debug sections when present. Clones
    /// share the companion rather than recursively cloning its metadata.
    pub external_debug_binary: Option<Arc<LoadedBinary>>,
}

impl LoadedBinary {
    /// Create a new LoadedBinary from inner data
    pub fn from_inner(inner: LoadedBinaryInner) -> Self {
        Self {
            inner: Arc::new(inner),
            dwarf_functions: Arc::new(std::collections::HashMap::new()),
            dwarf_function_types: Arc::new(std::collections::HashMap::new()),
            dwarf_pointer_types: Arc::new(std::collections::HashMap::new()),
            dwarf_typedef_aliases: Arc::new(std::collections::HashMap::new()),
            pdb_functions: Arc::new(std::collections::HashMap::new()),
            identity_report: None,
            packing: None,
            vm_protection: None,
            unpacked_from: None,
            go_version: None,
            function_candidates: Arc::new(Vec::new()),
            dwarf_lines: Arc::new(Vec::new()),
            eh_lsda: Arc::new(std::collections::HashMap::new()),
            external_debug_binary: None,
        }
    }

    /// Resolve an address to the source file/line it maps to, per the
    /// `.debug_line` matrix: the row with the greatest `address <= address`
    /// (a line's row marks where its instructions *begin*; anything up to
    /// the next row's address is still attributed to that line, unless that
    /// next row is an end-of-sequence/no-line marker, which yields `None`). Requires
    /// `dwarf_lines` sorted ascending by `address`, which is how
    /// `DwarfAnalyzer::analyze_lines` always produces it.
    pub fn line_for_address(&self, address: u64) -> Option<&DwarfLineRow> {
        // The last row at or before `address`; among rows sharing an address
        // that is the real one (markers sort first).
        let idx = self
            .dwarf_lines
            .partition_point(|row| row.address <= address);
        let row = self.dwarf_lines.get(idx.checked_sub(1)?)?;
        // A marker row ends the previous line's reach: gaps between units,
        // code built without line info, and anything past the last sequence
        // have no line.
        (row.line != 0).then_some(row)
    }

    /// The TOC pointer a linked PowerPC64 ELFv1 image starts with: the second
    /// doubleword of the `.opd` descriptor `e_entry` names, before any load
    /// bias. `entry_point` already holds the descriptor's code address, and the
    /// kernel puts this one in `r2`.
    pub fn ppc64_entry_toc(&self) -> Option<u64> {
        const EM_PPC64: u16 = 21;
        let header = self.data.as_slice().get(..32)?;
        // ELFCLASS64, ELFDATA2MSB, ET_EXEC or ET_DYN.
        if !header.starts_with(b"\x7fELF\x02\x02")
            || !matches!(u16::from_be_bytes([header[16], header[17]]), 2 | 3)
            || u16::from_be_bytes([header[18], header[19]]) != EM_PPC64
        {
            return None;
        }
        let descriptor = u64::from_be_bytes(header[24..32].try_into().ok()?);
        let opd = self.sections.iter().find(|section| {
            section.name == ".opd"
                && descriptor
                    .checked_sub(section.virtual_address)
                    .is_some_and(|offset| offset.saturating_add(16) <= section.file_size)
        })?;
        let at = usize::try_from(opd.file_offset + (descriptor - opd.virtual_address) + 8).ok()?;
        let word = self.data.as_slice().get(at..at.checked_add(8)?)?;
        Some(u64::from_be_bytes(word.try_into().ok()?))
    }

    /// Get immutable reference to inner data
    #[inline]
    pub fn inner(&self) -> &LoadedBinaryInner {
        &self.inner
    }

    /// Get Ghidra-compatible compiler ID based on detections
    pub fn get_ghidra_compiler_id(&self) -> Option<String> {
        if let Some(load_spec) = &self.load_spec {
            if load_spec.pair.compiler_spec_id.as_str() == "default"
                && self.rich_header_records.is_some()
            {
                return Some("windows".to_string());
            }
            return Some(load_spec.pair.compiler_spec_id.as_str().to_string());
        }
        if self.rich_header_records.is_some() {
            return Some("windows".to_string());
        }
        let detection = crate::detector::detect(self);
        let is_pe = self.format.to_ascii_uppercase().starts_with("PE");
        detection.compiler().map(|d| {
            // These are names of the detector's compiler rules, mapped to the
            // compiler IDs `fission_signatures::load_ghidra_patterns` knows.
            match d.name.to_lowercase().as_str() {
                "microsoft visual c++" => "windows".to_string(),
                "gcc" | "mingw" => {
                    if is_pe {
                        "windows".to_string()
                    } else {
                        "gcc".to_string()
                    }
                }
                "clang" => "clang".to_string(),
                "borland c++" => "borlandcpp".to_string(),
                "borland delphi" => "borlanddelphi".to_string(),
                _ => "default".to_string(),
            }
        })
    }

    /// `e_flags` of an ELF file's header; `None` for any other input.
    pub fn elf_header_flags(&self) -> Option<u32> {
        let data = self.inner.data.as_slice();
        if data.get(..4)? != b"\x7fELF" {
            return None;
        }
        let at = match data.get(4)? {
            1 => 0x24,
            2 => 0x30,
            _ => return None,
        };
        let word: [u8; 4] = data.get(at..at + 4)?.try_into().ok()?;
        match data.get(5)? {
            1 => Some(u32::from_le_bytes(word)),
            2 => Some(u32::from_be_bytes(word)),
            _ => None,
        }
    }

    /// Canonical SLEIGH language ID selected by the loader.
    pub fn sleigh_language_id(&self) -> Option<&str> {
        self.load_spec
            .as_ref()
            .map(|spec| spec.pair.language_id.as_str())
    }

    pub fn load_spec(&self) -> Option<&BinaryLoadSpec> {
        self.load_spec.as_ref()
    }

    /// A token for the inner data exactly as it is now, for memoizing
    /// values derived from it.
    ///
    /// The inner data is copy-on-write behind an `Arc`. While a `Weak` to an
    /// allocation exists, that allocation can be neither freed -- so no other
    /// snapshot can take its address -- nor mutated in place: `Arc::get_mut`
    /// refuses and `Arc::make_mut` moves the data to a new allocation. A
    /// value stored beside the token is therefore current for a binary
    /// exactly when [`Self::is_inner_snapshot`] accepts the token.
    pub fn inner_snapshot(&self) -> std::sync::Weak<LoadedBinaryInner> {
        Arc::downgrade(&self.inner)
    }

    /// Whether `token` was taken from the inner data this binary has now.
    pub fn is_inner_snapshot(&self, token: &std::sync::Weak<LoadedBinaryInner>) -> bool {
        std::ptr::eq(token.as_ptr(), Arc::as_ptr(&self.inner))
    }

    /// Get mutable reference with COW semantics
    /// Clones the inner data only if there are other references
    #[inline]
    pub fn inner_mut(&mut self) -> &mut LoadedBinaryInner {
        Arc::make_mut(&mut self.inner)
    }

    /// Check if this is the only reference (for debugging)
    #[inline]
    pub fn is_unique(&self) -> bool {
        Arc::strong_count(&self.inner) == 1
    }

    /// Whether the function entered at `address` runs in the low-bit alternate
    /// code mode (Thumb on ARM). `address` may carry the mode bit.
    pub fn runs_in_low_bit_mode(&self, address: u64) -> bool {
        self.low_bit_mode_starts
            .binary_search(&(address & !1))
            .is_ok()
    }

    /// The parts of `[start, end)` the object file marks as data.
    pub fn mapped_data_in_range(&self, start: u64, end: u64) -> Vec<(u64, u64)> {
        self.mapped_data_ranges
            .iter()
            .copied()
            .filter(|&(from, to)| from < end && to > start)
            .collect()
    }

    /// Record `address` (mode bit ignored) as a low-bit-mode function entry.
    pub fn mark_low_bit_mode_start(&mut self, address: u64) {
        let address = address & !1;
        let starts = &mut self.inner_mut().low_bit_mode_starts;
        if let Err(position) = starts.binary_search(&address) {
            starts.insert(position, address);
        }
    }

    /// COFF/PE label addresses within `[start, end)` suitable as CFG block leaders.
    pub fn cfg_block_entry_hints_in_range(&self, start: u64, end: u64) -> Vec<u64> {
        self.cfg_label_leaders
            .iter()
            .copied()
            .filter(|addr| *addr >= start && *addr < end)
            .collect()
    }
}

// Deref allows direct field access: binary.path instead of binary.inner().path
impl std::ops::Deref for LoadedBinary {
    type Target = LoadedBinaryInner;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

// DerefMut provides COW semantics: modifying binary.path clones if needed
impl std::ops::DerefMut for LoadedBinary {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.inner_mut()
    }
}

/// Builder for LoadedBinary
pub struct LoadedBinaryBuilder {
    path: String,
    hash: String,
    /// BLAKE3 of `data`, the bytes `hash` spells in hex.
    content_digest: [u8; 32],
    data: DataBuffer,
    arch_spec: String,
    load_spec: Option<BinaryLoadSpec>,
    architecture: Option<ArchitectureDescriptor>,
    entry_point: u64,
    image_base: u64,
    functions: Vec<FunctionInfo>,
    sections: Vec<SectionInfo>,
    is_64bit: bool,
    format: String,
    iat_symbols: std::collections::HashMap<u64, String>,
    global_symbols: std::collections::HashMap<u64, String>,
    global_symbol_sizes: std::collections::HashMap<u64, u64>,
    loader_symbols: Vec<LoaderSymbolInfo>,
    relocation_symbols: std::collections::HashMap<u64, String>,
    pool_records: Vec<PoolRecord>,
    pdb_debug_info: Option<PdbDebugInfo>,
    relocations: Vec<RelocationEntry>,
    rich_header_records: Option<Vec<RichHeaderRecord>>,
    symbol_versions: std::collections::HashMap<u64, String>,
    symbol_version_names: std::collections::HashMap<String, String>,
    inferred_types: Vec<InferredTypeInfo>,
    cfg_label_leaders: Vec<u64>,
    low_bit_mode_starts: Vec<u64>,
    mapped_data_ranges: Vec<(u64, u64)>,
}
