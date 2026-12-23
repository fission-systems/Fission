//! DWARF Function Information Extraction
//!
//! Extracts function names, parameters, return types, and local variables
//! from DWARF debug information.

use crate::loader::types::{
    DwarfFrameBase, DwarfFunctionInfo, DwarfLocalVar, DwarfLocation, DwarfParamInfo,
};
use gimli::{DebuggingInformationEntry, DwAt, DwTag, EndianSlice, RunTimeEndian, UnitOffset};
use std::collections::HashMap;

use super::analyzer::referenced_die;

/// Internal helper for building DwarfFunctionInfo during DFS
struct FuncBuilder {
    address: u64,
    name: String,
    return_type: Option<String>,
    params: Vec<DwarfParamInfo>,
    variadic: bool,
    local_vars: Vec<DwarfLocalVar>,
    frame_base: DwarfFrameBase,
    size: u64,
}

impl FuncBuilder {
    fn build(self) -> Option<DwarfFunctionInfo> {
        Some(DwarfFunctionInfo {
            address: self.address,
            name: self.name,
            return_type: self.return_type,
            params: self.params,
            variadic: self.variadic,
            local_vars: self.local_vars,
            frame_base: self.frame_base,
            size: self.size,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LocationListEntryKind {
    Register(u64),
    ConstantValue,
    Other,
}

/// Select the one register that carries a variable after an optional
/// constant-valued prefix. Optimized code commonly keeps a local as a DWARF
/// stack-value constant until its first update, then materializes it in one
/// register. That is one variable identity, not register reuse. Constants
/// after materialization, a non-constant computed location, or two distinct
/// registers remain ambiguous and are rejected.
fn register_after_leading_constants(entries: &[LocationListEntryKind]) -> Option<u64> {
    let mut agreed_register = None;
    for entry in entries {
        match *entry {
            LocationListEntryKind::ConstantValue if agreed_register.is_none() => {}
            LocationListEntryKind::Register(register) => match agreed_register {
                None => agreed_register = Some(register),
                Some(previous) if previous == register => {}
                Some(_) => return None,
            },
            LocationListEntryKind::ConstantValue | LocationListEntryKind::Other => return None,
        }
    }
    agreed_register
}

/// Function extraction methods for DwarfAnalyzer
impl<'a> super::analyzer::DwarfAnalyzer<'a> {
    /// Extract all function information from DWARF
    pub(super) fn analyze_functions_inner(&self) -> Result<Vec<DwarfFunctionInfo>, gimli::Error> {
        let dwarf = self.build_dwarf()?;
        let mut functions = Vec::new();

        let mut units = dwarf.units();
        while let Some(unit_header) = units.next()? {
            let unit = dwarf.unit(unit_header)?;

            // Build type cache for this compilation unit
            let mut type_cache: HashMap<UnitOffset<usize>, String> = HashMap::new();
            self.collect_type_names(&unit, &dwarf, &mut type_cache)?;
            self.functions_in_unit(&unit, &dwarf, &type_cache, &mut functions)?;
        }

        Ok(functions)
    }

    /// Offsets of a DIE (a subprogram or one of its parameters) and then of
    /// the DIEs it points at through `DW_AT_specification` /
    /// `DW_AT_abstract_origin`, nearest first.
    /// The walk is bounded: a reference cycle only a malformed `.debug_info`
    /// produces must not hang the loader.
    fn origin_chain(
        &self,
        entry: &DebuggingInformationEntry<EndianSlice<'a, RunTimeEndian>, usize>,
        unit: &gimli::Unit<EndianSlice<'a, RunTimeEndian>, usize>,
    ) -> Result<Vec<UnitOffset<usize>>, gimli::Error> {
        const MAX_HOPS: usize = 4;
        let mut chain = vec![entry.offset()];
        let mut current = entry.offset();
        for _ in 0..MAX_HOPS {
            let Some(die) = referenced_die(unit, current)? else {
                break;
            };
            let target = match die.attr_value(DwAt(0x47)) {
                Some(gimli::AttributeValue::UnitRef(offset)) => Some(offset),
                _ => match die.attr_value(DwAt(0x31)) {
                    Some(gimli::AttributeValue::UnitRef(offset)) => Some(offset),
                    _ => None,
                },
            };
            let Some(offset) = target else { break };
            if chain.contains(&offset) {
                break;
            }
            chain.push(offset);
            current = offset;
        }
        Ok(chain)
    }

    /// Resolve a `DW_TAG_subprogram`'s size from `DW_AT_high_pc`.
    ///
    /// Per the DWARF spec, `DW_AT_high_pc` is either an absolute address
    /// (`DW_FORM_addr`/`DW_FORM_addrx*`, same as `DW_AT_low_pc`) or an
    /// unsigned constant *offset from* `DW_AT_low_pc` (`DW_FORM_data*`/
    /// `DW_FORM_udata`) -- compilers are free to pick either, and modern GCC
    /// (observed: GCC 16) emits the offset form. Reading the raw integer
    /// through `get_attr_u64` without checking the form silently produces the
    /// wrong end address for offset-form high_pc (a small byte count, far
    /// below `low_pc`), which used to collapse `size` to `0` via the
    /// `high > address` guard -- and a size-0 function can be mismatched
    /// against a *later* function's address by whatever consumes
    /// `DwarfFunctionInfo` by address range.
    fn subprogram_size(
        &self,
        entry: &DebuggingInformationEntry<EndianSlice<'a, RunTimeEndian>, usize>,
        low_pc: u64,
        unit: &gimli::Unit<EndianSlice<'a, RunTimeEndian>, usize>,
        dwarf: &gimli::Dwarf<EndianSlice<'a, RunTimeEndian>>,
    ) -> Result<u64, gimli::Error> {
        Ok(self
            .high_pc(entry, low_pc, unit, dwarf)?
            .map_or(0, |end| end.saturating_sub(low_pc)))
    }

    /// Extract the single-operation form of `DW_AT_frame_base` used by the
    /// fixed `DW_OP_fbreg` locations this loader exposes.  More complex or
    /// location-list frame bases remain `Unknown`; applying a guessed offset
    /// to those locals would be worse than leaving the debug hint unmatched.
    fn extract_frame_base(
        &self,
        entry: &DebuggingInformationEntry<EndianSlice<'a, RunTimeEndian>, usize>,
        unit: &gimli::Unit<EndianSlice<'a, RunTimeEndian>, usize>,
    ) -> Result<DwarfFrameBase, gimli::Error> {
        let Some(gimli::AttributeValue::Exprloc(expr)) = entry.attr_value(DwAt(0x40)) else {
            return Ok(DwarfFrameBase::Unknown);
        };
        let mut ops = expr.operations(unit.encoding());
        let first = ops.next()?;
        let second = ops.next()?;
        match (first, second) {
            (Some(gimli::Operation::CallFrameCFA), None) => Ok(DwarfFrameBase::CallFrameCfa),
            (Some(gimli::Operation::Register { register }), None) => {
                Ok(DwarfFrameBase::Register(u64::from(register.0)))
            }
            (
                Some(gimli::Operation::RegisterOffset {
                    register, offset, ..
                }),
                None,
            ) if offset == 0 => Ok(DwarfFrameBase::Register(u64::from(register.0))),
            _ => Ok(DwarfFrameBase::Unknown),
        }
    }

    /// Resolve a `DW_TAG_lexical_block`'s PC range from `DW_AT_low_pc`/
    /// `DW_AT_high_pc`, applying the same offset-vs-absolute `high_pc` form
    /// handling as `subprogram_size` -- confirmed via `llvm-dwarfdump -v`
    /// that GCC emits the offset form (`DW_FORM_data8`) here too, not just
    /// on `DW_TAG_subprogram`. Returns `None` for a block with no low_pc, or
    /// one using `DW_AT_ranges` for non-contiguous PCs instead of a single
    /// low/high pair (GCC does this under heavier optimization when a
    /// block's code gets split; not attempted here -- such a variable's
    /// scope degrades to `None`, same as being unscoped, rather than a
    /// wrong range).
    fn lexical_block_range(
        &self,
        entry: &DebuggingInformationEntry<EndianSlice<'a, RunTimeEndian>, usize>,
        unit: &gimli::Unit<EndianSlice<'a, RunTimeEndian>, usize>,
        dwarf: &gimli::Dwarf<EndianSlice<'a, RunTimeEndian>>,
    ) -> Result<Option<(u64, u64)>, gimli::Error> {
        let Some(low_pc) = self.get_attr_address(entry, DwAt(0x11), unit, dwarf)? else {
            return Ok(None);
        };
        Ok(self
            .high_pc(entry, low_pc, unit, dwarf)?
            .map(|end| (low_pc, end)))
    }

    fn high_pc(
        &self,
        entry: &DebuggingInformationEntry<EndianSlice<'a, RunTimeEndian>, usize>,
        low_pc: u64,
        unit: &gimli::Unit<EndianSlice<'a, RunTimeEndian>, usize>,
        dwarf: &gimli::Dwarf<EndianSlice<'a, RunTimeEndian>>,
    ) -> Result<Option<u64>, gimli::Error> {
        let attr = DwAt(0x12);
        if let Some(address) = self.get_attr_address(entry, attr, unit, dwarf)? {
            return Ok(Some(address));
        }
        // A constant high_pc encodes a length from low_pc.
        Ok(self
            .get_attr_u64(entry, attr)?
            .map(|size| low_pc.saturating_add(size)))
    }

    /// Extract parameter information from a DW_TAG_formal_parameter DIE
    pub(super) fn extract_param_info(
        &self,
        entry: &DebuggingInformationEntry<EndianSlice<'a, RunTimeEndian>, usize>,
        unit: &gimli::Unit<EndianSlice<'a, RunTimeEndian>, usize>,
        dwarf: &gimli::Dwarf<EndianSlice<'a, RunTimeEndian>>,
        type_cache: &HashMap<UnitOffset<usize>, String>,
    ) -> Result<Option<DwarfParamInfo>, gimli::Error> {
        // A concrete out-of-line instance (what -O2 emits for a function that
        // was also inlined) names and types its parameters only through
        // DW_AT_abstract_origin; the location stays on the concrete DIE.
        let mut name = String::new();
        let mut resolved_type = None;
        let mut byte_size = None;
        for offset in self.origin_chain(entry, unit)? {
            let Some(link) = referenced_die(unit, offset)? else {
                continue;
            };
            if name.is_empty() {
                name = self
                    .get_attr_string(&link, DwAt(0x03), unit, dwarf)?
                    .unwrap_or_default();
            }
            if resolved_type.is_none() {
                resolved_type = self.resolve_type_ref(&link, unit, type_cache)?;
            }
            if byte_size.is_none() {
                byte_size = self.resolve_type_byte_size(&link, unit)?;
            }
        }
        if name.is_empty() {
            return Ok(None);
        }

        let type_name = resolved_type.unwrap_or_else(|| "int".to_string());

        let location = self.extract_location(entry, unit, dwarf)?;

        Ok(Some(DwarfParamInfo {
            name,
            type_name,
            location,
            byte_size,
        }))
    }

    /// Extract local variable information from a DW_TAG_variable DIE
    pub(super) fn extract_local_var_info(
        &self,
        entry: &DebuggingInformationEntry<EndianSlice<'a, RunTimeEndian>, usize>,
        unit: &gimli::Unit<EndianSlice<'a, RunTimeEndian>, usize>,
        dwarf: &gimli::Dwarf<EndianSlice<'a, RunTimeEndian>>,
        type_cache: &HashMap<UnitOffset<usize>, String>,
    ) -> Result<Option<DwarfLocalVar>, gimli::Error> {
        let name = self
            .get_attr_string(entry, DwAt(0x03), unit, dwarf)?
            .unwrap_or_default();
        if name.is_empty() {
            return Ok(None);
        }

        let type_name = self
            .resolve_type_ref(entry, unit, type_cache)?
            .unwrap_or_else(|| "int".to_string());

        let location = self.extract_location(entry, unit, dwarf)?;

        Ok(Some(DwarfLocalVar {
            name,
            type_name,
            location,
            // Filled in by the caller, which knows the current scope_stack;
            // this function only has the DIE, not the DFS traversal state.
            scope: None,
        }))
    }

    /// Extract DW_AT_location → DwarfLocation
    ///
    /// Handles both a bare `Exprloc` (location is invariant for the whole
    /// declared scope) and a location list (`LocListsRef` / `DebugLocListsIndex`
    /// — location varies across PC ranges, the common shape real compilers
    /// emit for locals even when the underlying storage never actually
    /// changes). For a location list we report `DwarfLocation::Register` when
    /// every range resolves to the exact same register, or when a prefix of
    /// pure constant stack-values is followed by ranges in one register. The
    /// latter is the canonical optimized induction-local shape: the variable
    /// is constant until its first update, then gains physical storage. A
    /// constant after materialization, an `entry_value`/computed location, or
    /// disagreement between registers remains `Unknown` -- a missed rename,
    /// never a wrong one.
    pub(super) fn extract_location(
        &self,
        entry: &DebuggingInformationEntry<EndianSlice<'a, RunTimeEndian>, usize>,
        unit: &gimli::Unit<EndianSlice<'a, RunTimeEndian>, usize>,
        dwarf: &gimli::Dwarf<EndianSlice<'a, RunTimeEndian>>,
    ) -> Result<DwarfLocation, gimli::Error> {
        match entry.attr_value(DwAt(0x02)) {
            Some(gimli::AttributeValue::Exprloc(expr)) => self.parse_location_expr(expr, unit),
            Some(
                attr @ (gimli::AttributeValue::LocationListsRef(_)
                | gimli::AttributeValue::DebugLocListsIndex(_)),
            ) => Ok(self.parse_location_list(attr, unit, dwarf)),
            _ => Ok(DwarfLocation::Unknown),
        }
    }

    /// Resolve a location-list attribute to a single register under the
    /// agreement/leading-constant contract documented on `extract_location`.
    fn parse_location_list(
        &self,
        attr: gimli::AttributeValue<EndianSlice<'a, RunTimeEndian>>,
        unit: &gimli::Unit<EndianSlice<'a, RunTimeEndian>, usize>,
        dwarf: &gimli::Dwarf<EndianSlice<'a, RunTimeEndian>>,
    ) -> DwarfLocation {
        let Some(mut iter) = (match dwarf.attr_locations(unit, attr) {
            Ok(iter) => iter,
            Err(error) => {
                tracing::debug!(?error, "ignoring malformed DWARF location list");
                return DwarfLocation::Unknown;
            }
        }) else {
            return DwarfLocation::Unknown;
        };

        let mut entries = Vec::new();
        loop {
            let next = match iter.next() {
                Ok(next) => next,
                Err(error) => {
                    tracing::debug!(?error, "ignoring malformed DWARF location-list entry");
                    return DwarfLocation::Unknown;
                }
            };
            let Some(list_entry) = next else {
                break;
            };
            entries.push(self.classify_location_list_expr(list_entry.data, unit.encoding()));
        }

        register_after_leading_constants(&entries)
            .map(|register| DwarfLocation::Register(format!("reg{register}")))
            .unwrap_or(DwarfLocation::Unknown)
    }

    fn classify_location_list_expr(
        &self,
        expr: gimli::Expression<EndianSlice<'a, RunTimeEndian>>,
        encoding: gimli::Encoding,
    ) -> LocationListEntryKind {
        let mut ops = expr.operations(encoding);
        let first = match ops.next() {
            Ok(operation) => operation,
            Err(error) => {
                tracing::debug!(?error, "ignoring malformed DWARF location expression");
                return LocationListEntryKind::Other;
            }
        };
        let second = match ops.next() {
            Ok(operation) => operation,
            Err(error) => {
                tracing::debug!(?error, "ignoring malformed DWARF location expression");
                return LocationListEntryKind::Other;
            }
        };
        let third = match ops.next() {
            Ok(operation) => operation,
            Err(error) => {
                tracing::debug!(?error, "ignoring malformed DWARF location expression");
                return LocationListEntryKind::Other;
            }
        };

        match (first, second, third) {
            (Some(gimli::Operation::Register { register }), None, None) => {
                LocationListEntryKind::Register(u64::from(register.0))
            }
            (
                Some(gimli::Operation::RegisterOffset { register, .. }),
                Some(gimli::Operation::StackValue),
                None,
            ) if !self
                .dwarf_stack_base_registers()
                .contains(&u64::from(register.0)) =>
            {
                LocationListEntryKind::Register(u64::from(register.0))
            }
            (
                Some(
                    gimli::Operation::UnsignedConstant { .. }
                    | gimli::Operation::SignedConstant { .. },
                ),
                Some(gimli::Operation::StackValue),
                None,
            ) => LocationListEntryKind::ConstantValue,
            _ => LocationListEntryKind::Other,
        }
    }

    /// Parse a DWARF location expression to extract stack offset or register
    fn parse_location_expr(
        &self,
        expr: gimli::Expression<EndianSlice<'a, RunTimeEndian>>,
        unit: &gimli::Unit<EndianSlice<'a, RunTimeEndian>, usize>,
    ) -> Result<DwarfLocation, gimli::Error> {
        let mut ops = expr.operations(unit.encoding());
        if let Ok(Some(op)) = ops.next() {
            match op {
                gimli::Operation::FrameOffset { offset } => Ok(DwarfLocation::StackOffset(offset)),
                gimli::Operation::Register { register } => {
                    Ok(DwarfLocation::Register(format!("reg{}", register.0)))
                }
                gimli::Operation::RegisterOffset {
                    register, offset, ..
                } => {
                    // If the architecture's frame/stack base is used, treat
                    // the operation as a stack-relative offset. DWARF
                    // register numbers are target-specific.
                    if self
                        .dwarf_stack_base_registers()
                        .contains(&u64::from(register.0))
                    {
                        Ok(DwarfLocation::StackOffset(offset))
                    } else {
                        Ok(DwarfLocation::Register(format!("reg{}", register.0)))
                    }
                }
                _ => Ok(DwarfLocation::Unknown),
            }
        } else {
            Ok(DwarfLocation::Unknown)
        }
    }
}

#[cfg(test)]
mod location_list_tests {
    use super::{LocationListEntryKind as Entry, register_after_leading_constants};
    use crate::loader::dwarf::DwarfAnalyzer;
    use crate::loader::types::{DataBuffer, LoadedBinaryBuilder};
    use gimli::{Encoding, EndianSlice, Expression, Format, RunTimeEndian};

    #[test]
    fn accepts_constant_prefix_followed_by_one_register() {
        assert_eq!(
            register_after_leading_constants(&[
                Entry::ConstantValue,
                Entry::Register(2),
                Entry::Register(2),
            ]),
            Some(2)
        );
    }

    #[test]
    fn rejects_register_reuse_and_nonleading_constants() {
        assert_eq!(
            register_after_leading_constants(&[Entry::Register(2), Entry::Register(3)]),
            None
        );
        assert_eq!(
            register_after_leading_constants(&[Entry::Register(2), Entry::ConstantValue]),
            None
        );
        assert_eq!(
            register_after_leading_constants(&[Entry::ConstantValue, Entry::Other]),
            None
        );
    }

    #[test]
    fn malformed_location_expression_is_an_unknown_entry() {
        let binary = LoadedBinaryBuilder::new(
            "malformed-location.elf".to_string(),
            DataBuffer::Heap(Vec::new()),
        )
        .format("test")
        .arch_spec("x86:LE:64:default")
        .entry_point(0)
        .image_base(0)
        .is_64bit(true)
        .build()
        .expect("build malformed-location fixture");
        let analyzer = DwarfAnalyzer::new(&binary);
        let bytes = [0x50, 0x01]; // DW_OP_reg0 followed by an unassigned opcode.
        let expression = Expression(EndianSlice::new(&bytes, RunTimeEndian::Little));
        let encoding = Encoding {
            address_size: 8,
            format: Format::Dwarf32,
            version: 5,
        };

        assert_eq!(
            analyzer.classify_location_list_expr(expression, encoding),
            Entry::Other
        );
    }

    #[test]
    fn analyze_functions_preserves_unspecified_parameter_marker() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/variadic_subprogram_test.elf");
        let binary =
            crate::loader::LoadedBinary::from_file(&path).expect("load variadic DWARF fixture");
        let analyzer = DwarfAnalyzer::new(&binary);
        assert!(analyzer.has_debug_info(), "{:?}", binary.sections);
        let functions = analyzer.analyze_functions();
        let function = functions
            .iter()
            .find(|function| function.name == "fission_variadic_fixture")
            .unwrap_or_else(|| panic!("find variadic function in DWARF fixture: {functions:?}"));

        assert!(function.variadic);
        assert_eq!(
            function
                .params
                .iter()
                .map(|param| param.name.as_str())
                .collect::<Vec<_>>(),
            ["fixed", "format"]
        );
    }
}

#[cfg(test)]
mod specification_tests {
    use crate::loader::dwarf::DwarfAnalyzer;

    /// `g++ -O0 -g -fno-pie -no-pie` builds of `fixtures/x64_cpp_methods_{a,b}.cpp`.
    /// An out-of-line member function is a declaration inside its class
    /// (name, linkage name, return type) plus a definition at unit level
    /// that carries the code range and parameters and reaches the
    /// declaration through `DW_AT_specification`.
    fn dwarf_functions(fixture: &str) -> Vec<crate::loader::DwarfFunctionInfo> {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(fixture);
        let binary = crate::loader::LoadedBinary::from_file(&path).expect("load C++ DWARF fixture");
        let analyzer = DwarfAnalyzer::new(&binary);
        assert!(analyzer.has_debug_info());
        analyzer.analyze_functions()
    }

    fn find<'f>(
        functions: &'f [crate::loader::DwarfFunctionInfo],
        needle: &str,
    ) -> &'f crate::loader::DwarfFunctionInfo {
        functions
            .iter()
            .find(|f| f.name.contains(needle))
            .unwrap_or_else(|| {
                panic!(
                    "no DWARF function containing {needle:?}; have {:?}",
                    functions
                        .iter()
                        .map(|f| f.name.as_str())
                        .collect::<Vec<_>>()
                )
            })
    }

    #[test]
    fn out_of_line_methods_are_named_through_their_declaration() {
        let a = dwarf_functions("fixtures/x64_cpp_methods_a.elf");
        for needle in ["Base::get", "Derived::sum", "Base::vget"] {
            find(&a, needle);
        }
        let b = dwarf_functions("fixtures/x64_cpp_methods_b.elf");
        for needle in [
            "Shape::area",
            "Named::checksum",
            "Circle::perimeter",
            "Box<int>::twice",
            "Box<long>::twice",
        ] {
            find(&b, needle);
        }
    }

    #[test]
    fn an_out_of_line_method_takes_its_return_type_from_the_declaration() {
        // The definition DIE has no DW_AT_type; reading it as "no type" made
        // every such method return void.
        let a = dwarf_functions("fixtures/x64_cpp_methods_a.elf");
        let get = find(&a, "Base::get");
        assert_eq!(get.return_type.as_deref(), Some("int"), "{get:?}");
        let b = dwarf_functions("fixtures/x64_cpp_methods_b.elf");
        let area = find(&b, "Shape::area");
        assert_eq!(area.return_type.as_deref(), Some("double"), "{area:?}");
    }

    #[test]
    fn out_of_line_methods_keep_the_parameters_the_definition_names() {
        let a = dwarf_functions("fixtures/x64_cpp_methods_a.elf");
        let sum = find(&a, "Derived::sum");
        let params: Vec<&str> = sum.params.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(params, ["this", "k"], "{sum:?}");
    }

    /// `this` of a const method is a const *pointer* to a const object. The
    /// qualifier that belongs to the pointer is written after the `*`; writing
    /// it in front as well gave `const const Derived*`, which says "const"
    /// twice about the object and nothing about the pointer.
    #[test]
    fn a_const_pointer_keeps_its_qualifier_after_the_star() {
        let a = dwarf_functions("fixtures/x64_cpp_methods_a.elf");
        let sum = find(&a, "Derived::sum");
        let this = sum.params.iter().find(|p| p.name == "this").expect("this");
        assert_eq!(this.type_name, "const Derived* const", "{sum:?}");
        let b = dwarf_functions("fixtures/x64_cpp_methods_b.elf");
        let area = find(&b, "Shape::area");
        let this = area.params.iter().find(|p| p.name == "this").expect("this");
        // Type names carry no namespace qualification (unchanged here).
        assert_eq!(this.type_name, "const Shape* const", "{area:?}");
    }

    /// The control: a pointer to a const object, with no qualifier on the
    /// pointer itself, still reads `const T*`.
    #[test]
    fn a_pointer_to_const_is_unchanged() {
        let a = dwarf_functions("fixtures/x64_cpp_methods_a.elf");
        let used = find(&a, "use(");
        let d = used.params.iter().find(|p| p.name == "d").expect("d");
        assert_eq!(d.type_name, "const Derived*", "{used:?}");
    }

    /// At -O2 the definition's parameters are `DW_TAG_formal_parameter` DIEs
    /// that carry no name or type of their own, only a `DW_AT_abstract_origin`
    /// to the parameter of the abstract instance. Dropping them registered the
    /// function with *no* parameters, and a call site then loses its arguments.
    #[test]
    fn parameters_are_read_through_their_abstract_origin() {
        let a = dwarf_functions("fixtures/x64_cpp_methods_a_o2.elf");
        let sum = find(&a, "Derived::sum");
        let params: Vec<&str> = sum.params.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(params, ["this", "k"], "{sum:?}");
        let b = dwarf_functions("fixtures/x64_cpp_methods_b_o2.elf");
        let area = find(&b, "Shape::area");
        let params: Vec<&str> = area.params.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(params, ["this", "mode"], "{area:?}");
        let k = sum.params.iter().find(|p| p.name == "k").expect("k");
        assert_eq!(k.type_name, "int", "{sum:?}");
    }

    /// A parameter's by-value size is read off its type, through `const`
    /// qualifiers and through the abstract origin of an -O2 definition. A
    /// caller placing stack arguments needs it: a `double` or `long` takes
    /// two 32-bit slots, and the name alone does not say so for a typedef or a
    /// struct named by its bare tag.
    #[test]
    fn parameters_carry_the_byte_size_of_their_type() {
        let b = dwarf_functions("fixtures/x64_cpp_methods_b.elf");
        let mut seen = std::collections::BTreeSet::new();
        for function in &b {
            for param in &function.params {
                let expected = if param.type_name.contains('*') {
                    8
                } else {
                    match param.type_name.as_str() {
                        "int" => 4,
                        "double" | "long" | "long int" => 8,
                        _ => continue,
                    }
                };
                assert_eq!(
                    param.byte_size,
                    Some(expected),
                    "{param:?} in {}",
                    function.name
                );
                seen.insert(expected);
            }
        }
        assert_eq!(
            seen.into_iter().collect::<Vec<_>>(),
            [4, 8],
            "both widths checked"
        );
        let a = dwarf_functions("fixtures/x64_cpp_methods_a_o2.elf");
        let sum = find(&a, "Derived::sum");
        let k = sum.params.iter().find(|p| p.name == "k").expect("k");
        assert_eq!(k.byte_size, Some(4), "{sum:?}");
    }

    /// The control: a plain function carries its own name and was always found.
    #[test]
    fn a_plain_function_is_unaffected() {
        let a = dwarf_functions("fixtures/x64_cpp_methods_a.elf");
        let helper = find(&a, "helper");
        let params: Vec<&str> = helper.params.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(params, ["x", "y"], "{helper:?}");
    }
}

/// Per-unit bodies of the passes above, so one walk over the units can run
/// them all with one type-name map per unit (`DwarfAnalyzer::analyze_all`).
impl<'a> super::analyzer::DwarfAnalyzer<'a> {
    /// One unit of [`Self::analyze_functions_inner`].
    pub(super) fn functions_in_unit(
        &self,
        unit: &gimli::Unit<EndianSlice<'a, RunTimeEndian>, usize>,
        dwarf: &gimli::Dwarf<EndianSlice<'a, RunTimeEndian>>,
        type_cache: &HashMap<UnitOffset<usize>, String>,
        functions: &mut Vec<DwarfFunctionInfo>,
    ) -> Result<(), gimli::Error> {
        // Use flat DFS iteration with depth tracking to avoid ownership issues
        // with EntriesTreeNode::children() consuming self
        let mut entries = unit.entries();
        let mut current_func: Option<FuncBuilder> = None;
        // The unit-relative depth of the current subprogram's own DIE.
        let mut func_die_depth: isize = 0;
        // Stack of enclosing `DW_TAG_lexical_block` PC ranges, each tagged
        // with the `func_depth` value *at that block's own DIE* (mirrors
        // how `func_depth == 1` marks the subprogram's own depth below).
        // A variable's scope is the top of this stack at the moment it's
        // visited -- the innermost block it's nested in, or `None` when
        // the stack is empty (declared directly under the function).
        let mut scope_stack: Vec<(isize, u64, u64)> = Vec::new();

        while let Some(entry) = entries.next_dfs()? {
            if current_func.is_some() {
                // We're inside a subprogram — track depth relative to the function DIE.
                // `func_depth` is 1 at the subprogram's own tag, so a direct child
                // is at 2; being at 1 means this
                // entry is back at the subprogram's *own* depth -- a sibling, not a child
                // (e.g. a trailing type DIE GCC places after a function's last real child,
                // immediately followed by the next DW_TAG_subprogram). The threshold must
                // be `<= 1`, not `<= 0`: with `<= 0`, a sibling at func_depth==1 was
                // wrongly treated as still "inside" the current subprogram, silently
                // folding the next function's own tag (unmatched by any case in the
                // children match below) and all of its params/locals into the current one.
                let func_depth = entry.depth() - func_die_depth + 1;

                if func_depth <= 1 {
                    // We've exited the subprogram — finalize it
                    if let Some(func) = current_func.take() {
                        if let Some(fi) = func.build() {
                            functions.push(fi);
                        }
                    }
                    scope_stack.clear();
                    // Fall through to check if this entry is another subprogram
                } else {
                    // Pop any lexical_block scopes whose own depth is at or
                    // past the depth we've DFS'd back to -- we've exited them.
                    while scope_stack.last().is_some_and(|&(d, _, _)| d >= func_depth) {
                        scope_stack.pop();
                    }

                    // Process children of the current subprogram
                    // Note: func_depth > 1 guarantees current_func is Some
                    let Some(func) = current_func.as_mut() else {
                        // This should never happen if func_depth tracking is correct
                        tracing::warn!("Inconsistent DWARF function depth tracking");
                        continue;
                    };
                    match entry.tag() {
                        // DW_TAG_formal_parameter. Only a *direct* child of the
                        // subprogram is one of its parameters. The same tag also
                        // appears under DW_TAG_inlined_subroutine, where it is a
                        // parameter of the function that was inlined here.
                        DwTag(0x05) if func_depth == 2 => {
                            if let Some(param) =
                                self.extract_param_info(entry, &unit, &dwarf, &type_cache)?
                            {
                                func.params.push(param);
                            }
                        }
                        DwTag(0x18) => {
                            // DW_TAG_unspecified_parameters marks the
                            // ellipsis in a variadic function prototype.
                            func.variadic = true;
                        }
                        DwTag(0x34) => {
                            // DW_TAG_variable (top-level or in lexical block)
                            if let Some(mut var) =
                                self.extract_local_var_info(entry, &unit, &dwarf, &type_cache)?
                            {
                                var.scope = scope_stack.last().map(|&(_, lo, hi)| (lo, hi));
                                func.local_vars.push(var);
                            }
                        }
                        DwTag(0x0b) => {
                            // DW_TAG_lexical_block
                            if let Some((lo, hi)) =
                                self.lexical_block_range(entry, &unit, &dwarf)?
                            {
                                scope_stack.push((func_depth, lo, hi));
                            }
                        }
                        _ => {}
                    }
                    continue;
                }
            }

            // Look for DW_TAG_subprogram at any level
            if entry.tag() == DwTag(0x2e) {
                // DW_TAG_subprogram — start collecting
                let Some(address) = self.get_attr_address(entry, DwAt(0x11), &unit, &dwarf)? else {
                    continue; // Declaration-only / inlined
                };

                // An out-of-line member function (and a template
                // instance) is a declaration inside its class plus a
                // definition that carries the code range and parameters
                // and reaches the declaration through DW_AT_specification
                // (or DW_AT_abstract_origin). The definition has neither a
                // name nor a return type of its own, so both come from the
                // first DIE of the chain that has one.
                let chain = self.origin_chain(entry, &unit)?;
                let mut raw_name = String::new();
                let mut return_type = None;
                let mut return_type_found = false;
                for &offset in &chain {
                    let Some(link) = referenced_die(unit, offset)? else {
                        continue;
                    };
                    if raw_name.is_empty() {
                        raw_name = self
                            .get_attr_string(&link, DwAt(0x6e), &unit, &dwarf)?
                            .or(self.get_attr_string(&link, DwAt(0x03), &unit, &dwarf)?)
                            .unwrap_or_default();
                    }
                    if !return_type_found && link.attr_value(DwAt(0x49)).is_some() {
                        return_type = self.resolve_return_type_ref(&link, &unit, &type_cache)?;
                        return_type_found = true;
                    }
                }
                if raw_name.is_empty() {
                    continue;
                }
                if !return_type_found {
                    // No DIE in the chain has a DW_AT_type: the function
                    // returns void.
                    return_type = self.resolve_return_type_ref(entry, &unit, &type_cache)?;
                }

                let name = crate::loader::demangle::demangle(&raw_name);
                let frame_base = self.extract_frame_base(entry, &unit)?;
                let size = self.subprogram_size(entry, address, &unit, &dwarf)?;

                current_func = Some(FuncBuilder {
                    address,
                    name,
                    return_type,
                    params: Vec::new(),
                    variadic: false,
                    local_vars: Vec::new(),
                    frame_base,
                    size,
                });
                func_die_depth = entry.depth();
            }
        }

        // Finalize any remaining function at end of unit
        if let Some(func) = current_func {
            if let Some(fi) = func.build() {
                functions.push(fi);
            }
        }
        Ok(())
    }
}
