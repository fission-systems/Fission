use rkyv::{Archive, Deserialize, Serialize};

/// Information about a function found in the binary
#[derive(Debug, Clone, Default, Archive, Deserialize, Serialize)]
pub struct FunctionInfo {
    /// Function name (may be empty for unnamed functions)
    pub name: String,
    /// Virtual address of the function
    pub address: u64,
    /// Size in bytes (0 if unknown)
    pub size: u64,
    /// Whether this is an exported function
    pub is_export: bool,
    /// Whether this is an imported function (stub)
    pub is_import: bool,
    /// Loader/discovery source for this function metadata.
    pub origin: Option<String>,
    /// Function classification such as code, import, import_thunk, export, or debug_symbol.
    pub kind: Option<String>,
    /// Source section name when known.
    pub source_section: Option<String>,
    /// External library/dylib/import descriptor name when known.
    pub external_library: Option<String>,
    /// Whether this function entry is a thunk/stub and should not be used as a decompile seed.
    pub is_thunk_like: bool,
    /// Exact control-flow target for loader-proven thunks, when available.
    pub thunk_target: Option<u64>,
}

impl FunctionInfo {
    /// `origin` of a function that discovery inferred from a reference or
    /// signature scan alone: no direct call, symbol, unwind record or load
    /// configuration names it.
    pub const SCAN_INFERRED_ORIGIN: &'static str = "sleigh-scan-inferred";

    /// Whether this start rests on a scan alone. Such a start belongs in the
    /// function inventory, but it is not evidence that the function before it
    /// ends there: a scan can hit the inside of a function.
    #[must_use]
    pub fn is_scan_inferred(&self) -> bool {
        self.origin.as_deref() == Some(Self::SCAN_INFERRED_ORIGIN)
    }

    /// The generic name of a function at `address` that has no symbol.
    #[must_use]
    pub fn generic_name(address: u64) -> String {
        format!("sub_{address:x}")
    }

    /// The name PE `.pdata` gives an unwind-table entry with no symbol.
    ///
    /// Kept as the loader has always spelled it, so decompiled output does not
    /// move; [`Self::name_is_generic`] recognises it.
    #[must_use]
    pub fn pdata_name(address: u64) -> String {
        format!("FUN_0x{address:x}")
    }

    /// Whether the shown name was made from the address alone rather than
    /// read from a symbol: no name, [`Self::generic_name`] or
    /// [`Self::pdata_name`] of this function's own address.
    ///
    /// A symbol that merely starts with `sub_` or `FUN_` is a real name, so
    /// only the exact spelling for this address counts.
    #[must_use]
    pub fn name_is_generic(&self) -> bool {
        let name = self.name.trim();
        name.is_empty()
            || name == Self::generic_name(self.address)
            || name == Self::pdata_name(self.address)
    }

    /// The name every output surface gives this function: its symbol, or
    /// [`Self::generic_name`] when none was recorded (an `.eh_frame` FDE or a
    /// Mach-O function start carries an address and no name).
    ///
    /// `name` itself stays empty in that case so analysis can still tell "no
    /// symbol" from a symbol; only what is shown, listed and looked up by
    /// name goes through here, so `list`, `disasm` and `decomp` agree.
    #[must_use]
    pub fn display_name(&self) -> std::borrow::Cow<'_, str> {
        if self.name.trim().is_empty() {
            std::borrow::Cow::Owned(Self::generic_name(self.address))
        } else {
            std::borrow::Cow::Borrowed(self.name.as_str())
        }
    }
}

#[cfg(test)]
mod function_info_tests {
    use super::FunctionInfo;

    #[test]
    fn an_unnamed_function_displays_its_generic_name() {
        let unnamed = FunctionInfo {
            address: 0x1001550,
            ..FunctionInfo::default()
        };
        assert_eq!(unnamed.display_name(), "sub_1001550");
        let blank = FunctionInfo {
            name: "  ".into(),
            address: 0x10,
            ..FunctionInfo::default()
        };
        assert_eq!(blank.display_name(), "sub_10");
        let named = FunctionInfo {
            name: "main".into(),
            address: 0x10,
            ..FunctionInfo::default()
        };
        assert_eq!(named.display_name(), "main");
    }

    #[test]
    fn only_a_name_made_from_the_own_address_is_generic() {
        let at = |name: &str, address: u64| FunctionInfo {
            name: name.into(),
            address,
            ..FunctionInfo::default()
        };
        assert!(at("", 0x401000).name_is_generic());
        assert!(at("  ", 0x401000).name_is_generic());
        assert!(at("sub_401000", 0x401000).name_is_generic());
        assert!(at("FUN_0x401000", 0x401000).name_is_generic());
        assert_eq!(FunctionInfo::pdata_name(0x401000), "FUN_0x401000");
        assert!(!at("main", 0x401000).name_is_generic());
        // A symbol whose text only looks generated is a symbol.
        assert!(!at("sub_401000", 0x402000).name_is_generic());
        assert!(!at("FUN_0x401000", 0x402000).name_is_generic());
        assert!(!at("sub_init", 0x401000).name_is_generic());
    }
}

/// Information about a section in the binary
#[derive(Debug, Clone, Archive, Deserialize, Serialize)]
pub struct SectionInfo {
    /// Section name
    pub name: String,
    /// Virtual address
    pub virtual_address: u64,
    /// Size in memory
    pub virtual_size: u64,
    /// Offset in file
    pub file_offset: u64,
    /// Size in file
    pub file_size: u64,
    /// Is this section executable?
    pub is_executable: bool,
    /// Is this section readable?
    pub is_readable: bool,
    /// Is this section writable?
    pub is_writable: bool,
}

impl SectionInfo {
    /// Whether this section describes addressable memory in the loaded image.
    ///
    /// Some file-only sections (for example non-allocated ELF debug sections)
    /// have a virtual-address field, often zero, without any runtime access
    /// permission. They must not make scalar values look like memory targets.
    #[must_use]
    pub const fn is_addressable(&self) -> bool {
        self.is_readable || self.is_writable || self.is_executable
    }
}

/// Information about a loaded binary (safe to send to plugins)
#[derive(Debug, Clone, Archive, Deserialize, Serialize)]
pub struct BinaryInfo {
    /// File path
    pub path: String,
    /// Binary format (PE, ELF, Mach-O)
    pub format: String,
    /// Is 64-bit
    pub is_64bit: bool,
    /// Entry point address
    pub entry_point: u64,
    /// Image base address
    pub image_base: u64,
    /// Number of functions
    pub function_count: usize,
    /// Number of sections
    pub section_count: usize,
}
