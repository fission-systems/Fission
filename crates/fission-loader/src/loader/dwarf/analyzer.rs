//! DWARF Analyzer - Main Coordinator
//!
//! Provides the main DwarfAnalyzer interface for extracting type and function
//! information from DWARF debug sections.

use super::sections::SectionData;
use super::types::{
    DwarfFunctionTypeInfo, DwarfPointerTypeInfo, DwarfTypeInfo, finish_function_types,
    finish_pointer_types, finish_typedef_aliases,
};
use crate::loader::LoadedBinary;
use crate::loader::types::DwarfFunctionInfo;
use gimli::{
    AttributeValue, DebuggingInformationEntry, DwAt, EndianSlice, RunTimeEndian, UnitOffset,
};
use std::collections::HashMap;

/// The four DIE passes' results, from one walk ([`DwarfAnalyzer::analyze_all`]).
#[derive(Debug, Default)]
pub struct DwarfAnalysis {
    pub types: Vec<DwarfTypeInfo>,
    pub function_types: Vec<DwarfFunctionTypeInfo>,
    pub pointer_types: Vec<DwarfPointerTypeInfo>,
    pub typedef_aliases: Vec<(String, String)>,
    pub functions: Vec<DwarfFunctionInfo>,
}

/// Run one pass over a unit unless it has already failed; its first error
/// replaces whatever it had collected.
fn run_pass<T>(
    slot: &mut Result<Vec<T>, gimli::Error>,
    pass: impl FnOnce(&mut Vec<T>) -> Result<(), gimli::Error>,
) {
    if let Ok(out) = slot {
        if let Err(error) = pass(out) {
            *slot = Err(error);
        }
    }
}

fn fail_pass<T>(slot: &mut Result<Vec<T>, gimli::Error>, error: gimli::Error) {
    if slot.is_ok() {
        *slot = Err(error);
    }
}

fn report_types(result: Result<Vec<DwarfTypeInfo>, gimli::Error>) -> Vec<DwarfTypeInfo> {
    match result {
        Ok(types) => {
            tracing::info!(
                "[DwarfAnalyzer] Extracted {} types from DWARF debug info",
                types.len()
            );
            types
        }
        Err(e) => {
            tracing::warn!("[DwarfAnalyzer] Error parsing DWARF types: {}", e);
            Vec::new()
        }
    }
}

fn report_function_types(
    result: Result<Vec<DwarfFunctionTypeInfo>, gimli::Error>,
) -> Vec<DwarfFunctionTypeInfo> {
    match result {
        Ok(function_types) => {
            tracing::info!(
                "[DwarfAnalyzer] Extracted {} function typedefs from DWARF debug info",
                function_types.len()
            );
            function_types
        }
        Err(error) => {
            tracing::warn!(
                "[DwarfAnalyzer] Error parsing DWARF function typedefs: {}",
                error
            );
            Vec::new()
        }
    }
}

fn report_typedef_aliases(
    result: Result<Vec<(String, String)>, gimli::Error>,
) -> Vec<(String, String)> {
    match result {
        Ok(aliases) => {
            tracing::info!(
                "[DwarfAnalyzer] Extracted {} typedef aliases from DWARF",
                aliases.len()
            );
            aliases
        }
        Err(error) => {
            tracing::warn!(
                "[DwarfAnalyzer] Error parsing DWARF typedef aliases: {}",
                error
            );
            Vec::new()
        }
    }
}

fn report_pointer_types(
    result: Result<Vec<DwarfPointerTypeInfo>, gimli::Error>,
) -> Vec<DwarfPointerTypeInfo> {
    match result {
        Ok(pointer_types) => {
            tracing::info!(
                "[DwarfAnalyzer] Extracted {} pointer typedefs from DWARF",
                pointer_types.len()
            );
            pointer_types
        }
        Err(error) => {
            tracing::warn!(
                "[DwarfAnalyzer] Error parsing DWARF pointer typedefs: {}",
                error
            );
            Vec::new()
        }
    }
}

fn report_functions(
    result: Result<Vec<DwarfFunctionInfo>, gimli::Error>,
) -> Vec<DwarfFunctionInfo> {
    match result {
        Ok(funcs) => {
            tracing::info!(
                "[DwarfAnalyzer] Extracted {} functions from DWARF debug info",
                funcs.len()
            );
            funcs
        }
        Err(e) => {
            tracing::warn!("[DwarfAnalyzer] Error parsing DWARF functions: {}", e);
            Vec::new()
        }
    }
}

/// The DIE that a unit-relative reference attribute points at.
///
/// `None` when the offset names no DIE (outside the unit, a null entry, an
/// unknown abbreviation code): the reference is dangling and the caller skips
/// it. An offset that does start a DIE whose attributes cannot be parsed is an
/// error, which fails the pass. Only a reference into the middle of another DIE
/// can get there: `collect_type_names` has already read every DIE of the unit's
/// own tree.
pub(super) fn referenced_die<'a>(
    unit: &gimli::Unit<EndianSlice<'a, RunTimeEndian>, usize>,
    offset: UnitOffset<usize>,
) -> Result<Option<DebuggingInformationEntry<EndianSlice<'a, RunTimeEndian>, usize>>, gimli::Error>
{
    match unit.entry(offset) {
        Ok(die) => Ok(Some(die)),
        Err(error) => {
            let starts_a_die = unit
                .entries_raw(Some(offset))
                .is_ok_and(|mut raw| matches!(raw.read_abbreviation(), Ok(Some(_))));
            if starts_a_die { Err(error) } else { Ok(None) }
        }
    }
}

/// DWARF debug information analyzer using gimli
pub struct DwarfAnalyzer<'a> {
    binary: &'a LoadedBinary,
    has_debug: bool,
}

impl<'a> DwarfAnalyzer<'a> {
    /// Create a new DWARF analyzer for the given binary
    pub fn new(binary: &'a LoadedBinary) -> Self {
        let has_debug = Self::debug_source_of(binary).sections.iter().any(|s| {
            let name = s.name.as_str();
            name == ".debug_info" || name == "__debug_info"
        });
        Self { binary, has_debug }
    }

    /// The `LoadedBinary` whose sections/bytes actually hold DWARF data --
    /// `binary.external_debug_binary` when this binary is stripped and a
    /// `.gnu_debuglink`/build-id companion was resolved (see
    /// `dwarf::external::resolve_external_debug_binary`), `binary` itself
    /// otherwise. Every section/byte access in this module goes through
    /// this, not `self.binary` directly, so the split-debug-info case is
    /// transparent to the rest of the analyzer.
    fn debug_source_of(binary: &'a LoadedBinary) -> &'a LoadedBinary {
        binary.external_debug_binary.as_deref().unwrap_or(binary)
    }

    fn debug_source(&self) -> &'a LoadedBinary {
        Self::debug_source_of(self.binary)
    }

    /// Return DWARF register numbers that can be used as a stack/frame base
    /// for this binary. DWARF register numbers are architecture-defined; they
    /// are not interchangeable across the language IDs below.
    pub(super) fn dwarf_stack_base_registers(&self) -> &'static [u64] {
        const AARCH64: &[u64] = &[29, 31];
        const ARM: &[u64] = &[11, 13];
        const ARM_THUMB: &[u64] = &[7, 11, 13];
        const MIPS: &[u64] = &[29, 30];
        const RISCV: &[u64] = &[2, 8];
        const X86_32: &[u64] = &[4, 5];
        const X86_64: &[u64] = &[6, 7];

        let architecture = self.binary.architecture.as_ref();
        let processor = architecture
            .map(|arch| arch.processor.as_str())
            .unwrap_or_default();
        let language_id = self.binary.arch_spec.as_str();
        let bitness = architecture.map(|arch| arch.bitness).or_else(|| {
            language_id
                .split(':')
                .nth(2)
                .and_then(|bits| bits.parse().ok())
        });

        if processor.eq_ignore_ascii_case("x86") || language_id.starts_with("x86:") {
            return if bitness == Some(32) { X86_32 } else { X86_64 };
        }
        if processor.eq_ignore_ascii_case("aarch64") || language_id.starts_with("AARCH64:") {
            return AARCH64;
        }
        if processor.eq_ignore_ascii_case("arm") || language_id.starts_with("ARM:") {
            let thumb_default = architecture
                .map(|arch| arch.variant.ends_with('T'))
                .unwrap_or(false)
                || language_id
                    .split(':')
                    .nth(3)
                    .is_some_and(|variant| variant.ends_with('T'));
            return if thumb_default { ARM_THUMB } else { ARM };
        }
        if processor.eq_ignore_ascii_case("mips") || language_id.starts_with("MIPS:") {
            return MIPS;
        }
        if processor.eq_ignore_ascii_case("riscv") || language_id.starts_with("RISCV:") {
            return RISCV;
        }

        &[]
    }

    /// Check if DWARF debug information is available
    pub fn has_debug_info(&self) -> bool {
        self.has_debug
    }

    /// Analyze DWARF info and extract type information (struct/class/union)
    pub fn analyze_types(&self) -> Vec<DwarfTypeInfo> {
        if !self.has_debug {
            return Vec::new();
        }
        report_types(self.analyze_types_inner())
    }

    /// Analyze DWARF function-pointer typedefs and retain their callable
    /// signatures for project-level declaration rendering.
    pub fn analyze_function_types(&self) -> Vec<DwarfFunctionTypeInfo> {
        if !self.has_debug {
            return Vec::new();
        }
        report_function_types(self.analyze_function_types_inner())
    }

    /// Analyze ordinary pointer typedefs and retain their pointee shape for
    /// downstream type recovery.
    pub fn analyze_pointer_types(&self) -> Vec<DwarfPointerTypeInfo> {
        if !self.has_debug {
            return Vec::new();
        }
        report_pointer_types(self.analyze_pointer_types_inner())
    }

    /// Analyze non-pointer, non-function typedef aliases so rendered C keeps
    /// each typedef's DWARF underlying type instead of inferring one from a
    /// narrow register use.
    pub fn analyze_typedef_aliases(&self) -> Vec<(String, String)> {
        if !self.has_debug {
            return Vec::new();
        }
        report_typedef_aliases(self.analyze_typedef_aliases_inner())
    }

    /// Analyze DWARF info and extract function information (name, params, locals)
    pub fn analyze_functions(&self) -> Vec<DwarfFunctionInfo> {
        if !self.has_debug {
            return Vec::new();
        }
        report_functions(self.analyze_functions_inner())
    }

    /// [`Self::analyze_types`], [`Self::analyze_function_types`],
    /// [`Self::analyze_pointer_types`] and [`Self::analyze_functions`] in one
    /// walk over the compilation units.
    ///
    /// Each of the four passes parses every unit and builds the same type-name
    /// map for it before reading its own DIEs; run one after another they did
    /// that four times. Here each unit is parsed and named once and handed to
    /// all four. The results are the ones the four calls return: each pass
    /// sees the units in the same order with the same map, and a pass that
    /// fails still comes back empty without stopping the other three.
    pub fn analyze_all(&self) -> DwarfAnalysis {
        if !self.has_debug {
            return DwarfAnalysis::default();
        }
        let mut types = Ok(Vec::new());
        let mut function_types = Ok(Vec::new());
        let mut pointer_types = Ok(Vec::new());
        let mut typedef_aliases = Ok(Vec::new());
        let mut functions = Ok(Vec::new());
        let shared = (|| -> Result<(), gimli::Error> {
            let dwarf = self.build_dwarf()?;
            let mut units = dwarf.units();
            while let Some(unit_header) = units.next()? {
                let unit = dwarf.unit(unit_header)?;
                let mut type_cache: HashMap<UnitOffset<usize>, String> = HashMap::new();
                self.collect_type_names(&unit, &dwarf, &mut type_cache)?;
                run_pass(&mut pointer_types, |out| {
                    self.pointer_types_in_unit(&unit, &dwarf, &type_cache, out)
                });
                run_pass(&mut function_types, |out| {
                    self.function_types_in_unit(&unit, &dwarf, &type_cache, out)
                });
                run_pass(&mut typedef_aliases, |out| {
                    self.typedef_aliases_in_unit(&unit, &dwarf, &type_cache, out)
                });
                run_pass(&mut types, |out| {
                    self.types_in_unit(&unit, &dwarf, &type_cache, out)
                });
                run_pass(&mut functions, |out| {
                    self.functions_in_unit(&unit, &dwarf, &type_cache, out)
                });
            }
            Ok(())
        })();
        // A failure every pass shares (sections, unit headers, type names)
        // fails each pass that had not already failed on its own.
        if let Err(error) = shared {
            fail_pass(&mut types, error);
            fail_pass(&mut function_types, error);
            fail_pass(&mut pointer_types, error);
            fail_pass(&mut typedef_aliases, error);
            fail_pass(&mut functions, error);
        }
        DwarfAnalysis {
            types: report_types(types),
            function_types: report_function_types(function_types.map(finish_function_types)),
            pointer_types: report_pointer_types(pointer_types.map(finish_pointer_types)),
            typedef_aliases: report_typedef_aliases(typedef_aliases.map(finish_typedef_aliases)),
            functions: report_functions(functions),
        }
    }

    // ========================================================================
    // gimli::Dwarf construction
    // ========================================================================

    /// Build a gimli::Dwarf instance from the binary's debug sections
    pub(super) fn build_dwarf(
        &self,
    ) -> Result<gimli::Dwarf<EndianSlice<'a, RunTimeEndian>>, gimli::Error> {
        let debug_source = self.debug_source();
        let sections = SectionData::new(debug_source);
        let data = debug_source.data.as_slice();
        let endian = if debug_source.is_little_endian() {
            RunTimeEndian::Little
        } else {
            RunTimeEndian::Big
        };

        let debug_ranges = gimli::DebugRanges::new(sections.get(".debug_ranges", data), endian);
        let debug_rnglists =
            gimli::DebugRngLists::new(sections.get(".debug_rnglists", data), endian);
        let ranges = gimli::RangeLists::new(debug_ranges, debug_rnglists);

        let debug_loc = gimli::DebugLoc::new(sections.get(".debug_loc", data), endian);
        let debug_loclists =
            gimli::DebugLocLists::new(sections.get(".debug_loclists", data), endian);
        let locations = gimli::LocationLists::new(debug_loc, debug_loclists);
        let debug_addr =
            gimli::DebugAddr::from(EndianSlice::new(sections.get(".debug_addr", data), endian));

        Ok(gimli::Dwarf {
            debug_abbrev: gimli::DebugAbbrev::new(sections.get(".debug_abbrev", data), endian),
            debug_info: gimli::DebugInfo::new(sections.get(".debug_info", data), endian),
            debug_str: gimli::DebugStr::new(sections.get(".debug_str", data), endian),
            debug_line: gimli::DebugLine::new(sections.get(".debug_line", data), endian),
            debug_line_str: gimli::DebugLineStr::new(sections.get(".debug_line_str", data), endian),
            // DWARF 5 names (`DW_FORM_strx*`) are indices into this table.
            // It was mapped but left out here, so every such lookup failed
            // and a DWARF 5 unit lost all of its names.
            debug_str_offsets: gimli::DebugStrOffsets::from(EndianSlice::new(
                sections.get(".debug_str_offsets", data),
                endian,
            )),
            debug_types: gimli::DebugTypes::new(sections.get(".debug_types", data), endian),
            debug_addr,
            ranges,
            locations,
            ..Default::default()
        })
    }

    // ========================================================================
    // Attribute helper methods (used by types.rs and functions.rs)
    // ========================================================================

    /// Get a string attribute value
    pub(super) fn get_attr_string(
        &self,
        entry: &DebuggingInformationEntry<EndianSlice<'a, RunTimeEndian>, usize>,
        attr_name: DwAt,
        unit: &gimli::Unit<EndianSlice<'a, RunTimeEndian>, usize>,
        dwarf: &gimli::Dwarf<EndianSlice<'a, RunTimeEndian>>,
    ) -> Result<Option<String>, gimli::Error> {
        match entry.attr_value(attr_name) {
            Some(AttributeValue::String(s)) => Ok(Some(s.to_string_lossy().to_string())),
            Some(AttributeValue::DebugStrRef(offset)) => {
                let s = dwarf.debug_str.get_str(offset)?;
                Ok(Some(s.to_string_lossy().to_string()))
            }
            Some(AttributeValue::DebugStrOffsetsIndex(index)) => {
                match dwarf.attr_string(unit, AttributeValue::DebugStrOffsetsIndex(index)) {
                    Ok(s) => Ok(Some(s.to_string_lossy().to_string())),
                    Err(_) => Ok(None),
                }
            }
            _ => Ok(None),
        }
    }

    /// Get a u64 attribute value
    pub(super) fn get_attr_u64(
        &self,
        entry: &DebuggingInformationEntry<EndianSlice<'a, RunTimeEndian>, usize>,
        attr_name: DwAt,
    ) -> Result<Option<u64>, gimli::Error> {
        match entry.attr_value(attr_name) {
            Some(AttributeValue::Udata(v)) => Ok(Some(v)),
            Some(AttributeValue::Data1(v)) => Ok(Some(v as u64)),
            Some(AttributeValue::Data2(v)) => Ok(Some(v as u64)),
            Some(AttributeValue::Data4(v)) => Ok(Some(v as u64)),
            Some(AttributeValue::Data8(v)) => Ok(Some(v)),
            Some(AttributeValue::Addr(v)) => Ok(Some(v)),
            _ => Ok(None),
        }
    }

    /// An address attribute (`DW_AT_low_pc`, `DW_AT_high_pc` in its address
    /// form): either the address itself (`DW_FORM_addr`) or, from DWARF 5 on,
    /// an index into `.debug_addr` (`DW_FORM_addrx*`), which is what clang
    /// emits by default. `get_attr_u64` knows only the first form, so every
    /// function of a clang DWARF 5 unit had no address and was dropped.
    pub(super) fn get_attr_address(
        &self,
        entry: &DebuggingInformationEntry<EndianSlice<'a, RunTimeEndian>, usize>,
        attr_name: DwAt,
        unit: &gimli::Unit<EndianSlice<'a, RunTimeEndian>, usize>,
        dwarf: &gimli::Dwarf<EndianSlice<'a, RunTimeEndian>>,
    ) -> Result<Option<u64>, gimli::Error> {
        match entry.attr_value(attr_name) {
            Some(AttributeValue::Addr(address)) => Ok(Some(address)),
            // A missing address table entry leaves this DIE's address unknown.
            // The DIE and the other compilation units can still be read.
            Some(AttributeValue::DebugAddrIndex(index)) => Ok(dwarf.address(unit, index).ok()),
            _ => Ok(None),
        }
    }

    /// Get a signed i64 attribute value -- needed for `DW_AT_const_value` on
    /// `DW_TAG_enumerator`, which producers encode as `Sdata` for negative
    /// enumerator values (`get_attr_u64` doesn't handle `Sdata` at all, so
    /// it can't be reused here without silently dropping negative values).
    pub(super) fn get_attr_i64(
        &self,
        entry: &DebuggingInformationEntry<EndianSlice<'a, RunTimeEndian>, usize>,
        attr_name: DwAt,
    ) -> Result<Option<i64>, gimli::Error> {
        match entry.attr_value(attr_name) {
            Some(AttributeValue::Sdata(v)) => Ok(Some(v)),
            Some(AttributeValue::Udata(v)) => Ok(Some(v as i64)),
            Some(AttributeValue::Data1(v)) => Ok(Some(v as i64)),
            Some(AttributeValue::Data2(v)) => Ok(Some(v as i64)),
            Some(AttributeValue::Data4(v)) => Ok(Some(v as i64)),
            Some(AttributeValue::Data8(v)) => Ok(Some(v as i64)),
            _ => Ok(None),
        }
    }

    /// Extract member offset from DW_AT_data_member_location
    pub(super) fn get_member_offset(
        &self,
        entry: &DebuggingInformationEntry<EndianSlice<'a, RunTimeEndian>, usize>,
    ) -> Result<Option<u32>, gimli::Error> {
        match entry.attr_value(DwAt(0x38)) {
            Some(AttributeValue::Udata(v)) => Ok(Some(v as u32)),
            Some(AttributeValue::Data1(v)) => Ok(Some(v as u32)),
            Some(AttributeValue::Data2(v)) => Ok(Some(v as u32)),
            Some(AttributeValue::Data4(v)) => Ok(Some(v as u32)),
            Some(AttributeValue::Sdata(v)) => Ok(Some(v as u32)),
            // DWARF 2 and 3 write the offset as an expression, `DW_OP_plus_uconst n`.
            Some(AttributeValue::Exprloc(expr)) => Ok(plus_uconst_offset(expr.0.slice())),
            Some(AttributeValue::Block(block)) => Ok(plus_uconst_offset(block.slice())),
            _ => Ok(None),
        }
    }
}

/// The `n` of a lone `DW_OP_plus_uconst n` (0x23, ULEB128 operand), which is
/// how DWARF 2/3 give a member's byte offset. Anything else is not a plain
/// offset and is left unread rather than guessed.
fn plus_uconst_offset(bytes: &[u8]) -> Option<u32> {
    let (&op, mut rest) = bytes.split_first()?;
    if op != 0x23 {
        return None;
    }
    let mut value: u64 = 0;
    let mut shift = 0u32;
    loop {
        let (&byte, tail) = rest.split_first()?;
        rest = tail;
        value |= u64::from(byte & 0x7f).checked_shl(shift)?;
        if byte & 0x80 == 0 {
            break;
        }
        shift += 7;
    }
    if !rest.is_empty() {
        return None;
    }
    u32::try_from(value).ok()
}

#[cfg(test)]
mod member_offset_tests {
    use super::plus_uconst_offset;

    #[test]
    fn a_lone_plus_uconst_is_an_offset() {
        assert_eq!(plus_uconst_offset(&[0x23, 0x08]), Some(8));
        assert_eq!(plus_uconst_offset(&[0x23, 0x80, 0x01]), Some(128));
        assert_eq!(plus_uconst_offset(&[0x23, 0x00]), Some(0));
    }

    #[test]
    fn anything_else_is_left_unread() {
        assert_eq!(plus_uconst_offset(&[]), None);
        assert_eq!(plus_uconst_offset(&[0x91, 0x08]), None); // DW_OP_fbreg
        assert_eq!(plus_uconst_offset(&[0x23]), None); // no operand
        assert_eq!(plus_uconst_offset(&[0x23, 0x80]), None); // unterminated ULEB
        assert_eq!(plus_uconst_offset(&[0x23, 0x08, 0x06]), None); // trailing ops
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::LoadedBinary;
    use crate::loader::types::{DataBuffer, LoadedBinaryBuilder};
    use std::path::PathBuf;

    #[test]
    fn test_analyzer_no_debug_info() {
        let binary = LoadedBinaryBuilder::new("test".to_string(), DataBuffer::Heap(Vec::new()))
            .format("test")
            .arch_spec("x86:LE:64:default")
            .entry_point(0)
            .image_base(0)
            .is_64bit(true)
            .build()
            .unwrap_or_else(|_| panic!("failed to build test LoadedBinary"));

        let analyzer = DwarfAnalyzer::new(&binary);
        assert!(!analyzer.has_debug_info());
        assert!(analyzer.analyze_types().is_empty());
        assert!(analyzer.analyze_functions().is_empty());
    }

    #[test]
    fn dwarf_stack_base_registers_follow_target_language() {
        let cases = [
            ("x86:LE:32:default", false, &[4, 5][..], &[6, 7][..]),
            ("x86:LE:64:default", true, &[6, 7][..], &[4, 5][..]),
            ("ARM:LE:32:v8", false, &[11, 13][..], &[6, 7][..]),
            ("ARM:LE:32:v8T", false, &[7, 11, 13][..], &[6][..]),
            ("AARCH64:LE:64:v8A", true, &[29, 31][..], &[6, 7][..]),
            ("RISCV:LE:64:default", true, &[2, 8][..], &[6, 7][..]),
        ];

        for (arch_spec, is_64bit, expected, rejected) in cases {
            let binary =
                LoadedBinaryBuilder::new(format!("{arch_spec}.elf"), DataBuffer::Heap(Vec::new()))
                    .format("test")
                    .arch_spec(arch_spec)
                    .entry_point(0)
                    .image_base(0)
                    .is_64bit(is_64bit)
                    .build()
                    .expect("build target-language fixture");
            let analyzer = DwarfAnalyzer::new(&binary);
            let registers = analyzer.dwarf_stack_base_registers();

            for register in expected {
                assert!(
                    registers.contains(register),
                    "{arch_spec} should classify DWARF register {register} as stack/frame base"
                );
            }
            for register in rejected {
                assert!(
                    !registers.contains(register),
                    "{arch_spec} should not classify DWARF register {register} as stack/frame base"
                );
            }
        }
    }

    /// `fixtures/x64_dyn_enum_test.elf`: GCC-compiled from a source with
    /// `enum Color { RED = 0, GREEN = 1, BLUE = 5, NEGATIVE_ONE = -1 };`,
    /// cross-checked against `objdump --dwarf=info` (confirms
    /// `DW_TAG_enumerator`'s `DW_AT_const_value` really is emitted as
    /// negative for `NEGATIVE_ONE`, exercising `get_attr_i64`'s `Sdata`
    /// handling, which `get_attr_u64` can't do at all).
    #[test]
    fn analyze_types_extracts_real_enum_values() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_dyn_enum_test.elf");
        assert!(
            path.is_file(),
            "missing fixture {} (rebuild: gcc -g -O0 -o x64_dyn_enum_test.elf enum_test.c)",
            path.display()
        );
        let binary = LoadedBinary::from_file(&path).expect("load enum test ELF");
        let analyzer = DwarfAnalyzer::new(&binary);
        assert!(analyzer.has_debug_info());

        let types = analyzer.analyze_types();
        let color = types
            .iter()
            .find(|t| t.name == "Color")
            .unwrap_or_else(|| panic!("expected a \"Color\" enum in {types:?}"));
        assert_eq!(color.kind, "enum");
        assert_eq!(color.size, 4);

        let value_of = |name: &str| -> i32 {
            color
                .members
                .iter()
                .find(|m| m.name == name)
                .unwrap_or_else(|| panic!("expected enumerator {name} in {:?}", color.members))
                .offset as i32
        };
        assert_eq!(value_of("RED"), 0);
        assert_eq!(value_of("GREEN"), 1);
        assert_eq!(value_of("BLUE"), 5);
        assert_eq!(value_of("NEGATIVE_ONE"), -1);
    }

    /// `fixtures/x64_dyn_array_test.elf`: GCC-compiled from a source with
    /// `struct WithArrays { int arr[10]; int matrix[3][4]; char name[16]; };`,
    /// cross-checked against `objdump --dwarf=info` first: each array
    /// member's `DW_TAG_array_type` has one `DW_TAG_subrange_type` child per
    /// dimension, each carrying `DW_AT_upper_bound` (not `DW_AT_count`) --
    /// `9`/`{2,3}`/`15` for `arr`/`matrix`/`name` respectively, i.e. this
    /// compiler always emits the "inclusive upper bound" form, exercising
    /// `array_subrange_dimensions`' `+ 1` fallback path, not its
    /// `DW_AT_count` branch.
    #[test]
    fn analyze_types_resolves_array_member_type_names() {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_dyn_array_test.elf");
        assert!(
            path.is_file(),
            "missing fixture {} (rebuild: gcc -g -O0 -o x64_dyn_array_test.elf array_test.c)",
            path.display()
        );
        let binary = LoadedBinary::from_file(&path).expect("load array test ELF");
        let analyzer = DwarfAnalyzer::new(&binary);
        assert!(analyzer.has_debug_info());

        let types = analyzer.analyze_types();
        let with_arrays = types
            .iter()
            .find(|t| t.name == "WithArrays")
            .unwrap_or_else(|| panic!("expected a \"WithArrays\" struct in {types:?}"));
        assert_eq!(with_arrays.kind, "struct");

        let type_name_of = |field: &str| -> &str {
            with_arrays
                .members
                .iter()
                .find(|m| m.name == field)
                .unwrap_or_else(|| panic!("expected field {field} in {:?}", with_arrays.members))
                .type_name
                .as_str()
        };
        assert_eq!(type_name_of("arr"), "int[10]");
        assert_eq!(type_name_of("matrix"), "int[3][4]");
        assert_eq!(type_name_of("name"), "char[16]");
    }

    /// `fixtures/x64_dwarf2_struct_test.elf`: `gcc -O0 -g -gdwarf-2` from
    /// `x64_dwarf2_struct_test.c`. DWARF 2 writes `DW_AT_data_member_location`
    /// as an expression (`DW_OP_plus_uconst n`) rather than a constant, so a
    /// reader that only takes constant forms puts every member at offset 0 and
    /// the decompiler falls back to `field_8`, `field_10`.
    #[test]
    fn analyze_types_reads_dwarf2_expression_member_offsets() {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_dwarf2_struct_test.elf");
        let binary = LoadedBinary::from_file(&path).expect("load DWARF 2 struct ELF");
        let analyzer = DwarfAnalyzer::new(&binary);
        assert!(analyzer.has_debug_info());
        let types = analyzer.analyze_types();
        let rec = types
            .iter()
            .find(|t| t.name == "rec")
            .unwrap_or_else(|| panic!("expected a \"rec\" struct in {types:?}"));
        let offset_of = |field: &str| -> u32 {
            rec.members
                .iter()
                .find(|m| m.name == field)
                .unwrap_or_else(|| panic!("expected field {field} in {:?}", rec.members))
                .offset
        };
        // struct rec { int a; long b; short c; char d; double e; };
        assert_eq!(offset_of("a"), 0);
        assert_eq!(offset_of("b"), 8);
        assert_eq!(offset_of("c"), 16);
        assert_eq!(offset_of("d"), 18);
        assert_eq!(offset_of("e"), 24);
    }

    /// `fixtures/x64_dyn_lexblock_test.elf`: GCC-compiled from a source with
    /// three nested `{ int total = ...; ... }` blocks, each shadowing the
    /// outer `total` (compiled with `-Wshadow` to confirm GCC actually
    /// treats them as three distinct variables, not one reused slot).
    /// Cross-checked against `llvm-dwarfdump -v --debug-info`: the two
    /// nested `DW_TAG_lexical_block`s use `DW_AT_high_pc [DW_FORM_data8]`
    /// (the offset-from-low_pc form, same as `DW_TAG_subprogram`'s
    /// `high_pc` -- confirming `lexical_block_range` needs the identical
    /// form handling `subprogram_size` already has), resolving to
    /// `[0x401113, 0x40113e)` for the outer block and `[0x401125, 0x401138)`
    /// for the inner one.
    #[test]
    fn analyze_functions_scopes_shadowed_locals_to_their_lexical_block() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/x64_dyn_lexblock_test.elf");
        let binary = LoadedBinary::from_file(&path).expect("load lexblock test ELF");
        let analyzer = DwarfAnalyzer::new(&binary);
        let functions = analyzer.analyze_functions();
        let compute = functions
            .iter()
            .find(|f| f.name == "compute")
            .unwrap_or_else(|| panic!("expected a \"compute\" function in {functions:?}"));

        assert_eq!(compute.local_vars.len(), 3, "{:?}", compute.local_vars);
        let by_offset = |offset: i64| {
            compute
                .local_vars
                .iter()
                .find(|v| matches!(v.location, crate::loader::types::DwarfLocation::StackOffset(o) if o == offset))
                .unwrap_or_else(|| panic!("expected a local at fbreg {offset} in {:?}", compute.local_vars))
        };

        // Function-level `total` (line 2): not nested in any block.
        assert_eq!(by_offset(-20).scope, None);
        // Outer block's `total` (line 4).
        assert_eq!(by_offset(-24).scope, Some((0x401113, 0x40113e)));
        // Inner (if-body) block's `total` (line 7) -- the innermost
        // enclosing block wins, not the outer one it's also nested in.
        assert_eq!(by_offset(-28).scope, Some((0x401125, 0x401138)));
    }
}

#[cfg(test)]
mod referenced_die_tests {
    use super::referenced_die;
    use gimli::{EndianSlice, RunTimeEndian, UnitOffset};

    /// Unit-relative offsets: the compile unit DIE is at 11, the base type at
    /// 12 and its eight `DW_AT_byte_size` bytes at 13..21. The byte at 19 is
    /// `2`, the base type's abbreviation code, with too few bytes after it for
    /// the attribute.
    #[test]
    fn dangling_references_are_skipped_but_broken_attributes_are_errors() {
        let abbrev = [
            0x01, 0x11, 0x01, 0x00, 0x00, // 1: compile_unit, has children
            0x02, 0x24, 0x00, 0x0b, 0x07, 0x00, 0x00, // 2: base_type, byte_size data8
            0x00,
        ];
        let info = [
            0x12, 0x00, 0x00, 0x00, // unit length
            0x04, 0x00, // version
            0x00, 0x00, 0x00, 0x00, // abbreviation table offset
            0x08, // address size
            0x01, // compile unit
            0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x7f, // base type
            0x00, // end of children
        ];
        let endian = RunTimeEndian::Little;
        let dwarf = gimli::Dwarf {
            debug_abbrev: gimli::DebugAbbrev::new(&abbrev, endian),
            debug_info: gimli::DebugInfo::new(&info, endian),
            ..gimli::Dwarf::<EndianSlice<'_, RunTimeEndian>>::default()
        };
        let header = dwarf.units().next().expect("unit header").expect("a unit");
        let unit = dwarf.unit(header).expect("unit");
        let at = |offset| referenced_die(&unit, UnitOffset(offset));

        let die = at(12).expect("a DIE").expect("present");
        assert_eq!(die.tag(), gimli::constants::DW_TAG_base_type);
        // Null entry, unknown abbreviation code, past the end of the unit.
        assert!(at(14).expect("null entry").is_none());
        assert!(at(20).expect("unknown code").is_none());
        assert!(at(500).expect("out of bounds").is_none());
        // A DIE starts here, but its attribute runs past the unit.
        assert!(at(19).is_err());
    }
}

#[cfg(test)]
mod dwarf5_string_offsets_tests {
    use super::DwarfAnalyzer;
    use crate::loader::LoadedBinary;

    fn fixture() -> LoadedBinary {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/x64_dwarf5_strx.elf");
        LoadedBinary::from_file(&path).expect("load DWARF 5 fixture")
    }

    #[test]
    fn unavailable_dwarf5_address_keeps_other_functions() {
        let mut binary = fixture();
        let address_section = binary
            .inner_mut()
            .sections
            .iter_mut()
            .find(|section| section.name == ".debug_addr")
            .unwrap();
        // Expose the header and the first indexed address to the analyzer.
        address_section.file_size = 16;

        let functions = DwarfAnalyzer::new(&binary).analyze_functions();
        assert!(
            functions
                .iter()
                .any(|function| function.name == "manhattan")
        );
        assert!(!functions.iter().any(|function| function.name == "entry"));
    }

    /// `fixtures/dwarf5_strx.c` built with `-gdwarf-5`: every name is a
    /// `DW_FORM_strx1` index into `.debug_str_offsets`. That section was
    /// found but never handed to gimli, so each lookup failed and every
    /// function, parameter, type and member came out unnamed.
    #[test]
    fn dwarf5_names_are_read_through_the_string_offsets_table() {
        let binary = fixture();
        assert!(
            binary
                .sections
                .iter()
                .any(|section| section.name == ".debug_str_offsets"),
            "the fixture must use the string offsets table"
        );
        let analyzer = DwarfAnalyzer::new(&binary);

        let functions = analyzer.analyze_functions();
        let manhattan = functions
            .iter()
            .find(|function| function.name == "manhattan")
            .unwrap_or_else(|| {
                let names: Vec<&str> = functions.iter().map(|f| f.name.as_str()).collect();
                panic!("no `manhattan` among {names:?}")
            });
        let params: Vec<&str> = manhattan.params.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(params, ["where", "scale"]);
        assert_eq!(manhattan.return_type.as_deref(), Some("long"));

        let types = analyzer.analyze_types();
        let point = types
            .iter()
            .find(|ty| ty.name == "point")
            .unwrap_or_else(|| panic!("no `point` among {types:?}"));
        let members: Vec<&str> = point.members.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(members, ["horizontal", "vertical"]);
    }

    /// `analyze_all` returns what the four separate passes return, and builds
    /// each unit's type-name map once instead of once per pass. The C++
    /// fixtures have classes, methods and lexical blocks; the DWARF 2 and 5
    /// ones cover the two form encodings.
    #[test]
    fn analyze_all_matches_the_four_passes_and_names_each_unit_once() {
        use super::super::types::TYPE_NAME_COLLECTIONS;

        for fixture in [
            "x64_cpp_methods_a.elf",
            "x64_cpp_methods_b_o2.elf",
            "x64_dyn_lexblock_test.elf",
            "x64_dwarf2_struct_test.elf",
            "x64_dwarf5_strx.elf",
            "variadic_subprogram_test.elf",
        ] {
            let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("fixtures")
                .join(fixture);
            let binary = LoadedBinary::from_file(&path).expect("load DWARF fixture");
            let analyzer = DwarfAnalyzer::new(&binary);
            assert!(analyzer.has_debug_info(), "{fixture} has no DWARF");

            let separate = (
                format!("{:?}", analyzer.analyze_types()),
                format!("{:?}", analyzer.analyze_function_types()),
                format!("{:?}", analyzer.analyze_pointer_types()),
                format!("{:?}", analyzer.analyze_typedef_aliases()),
                format!("{:?}", analyzer.analyze_functions()),
            );

            let dwarf = analyzer.build_dwarf().expect("build gimli::Dwarf");
            let mut units = dwarf.units();
            let mut unit_count = 0;
            while units.next().expect("unit header").is_some() {
                unit_count += 1;
            }
            assert!(unit_count > 0, "{fixture} has no units");

            TYPE_NAME_COLLECTIONS.with(|count| count.set(0));
            let all = analyzer.analyze_all();
            let collections = TYPE_NAME_COLLECTIONS.with(std::cell::Cell::get);
            assert_eq!(
                collections, unit_count,
                "{fixture}: type names built {collections} times for {unit_count} units"
            );
            assert!(
                !all.functions.is_empty(),
                "{fixture}: no DWARF functions recovered"
            );

            let combined = (
                format!("{:?}", all.types),
                format!("{:?}", all.function_types),
                format!("{:?}", all.pointer_types),
                format!("{:?}", all.typedef_aliases),
                format!("{:?}", all.functions),
            );
            assert!(separate.0 == combined.0, "{fixture}: types differ");
            assert!(
                separate.1 == combined.1,
                "{fixture}: function typedefs differ"
            );
            assert!(
                separate.2 == combined.2,
                "{fixture}: pointer typedefs differ"
            );
            assert!(
                separate.3 == combined.3,
                "{fixture}: typedef aliases differ"
            );
            assert!(separate.4 == combined.4, "{fixture}: functions differ");
        }
    }
}
