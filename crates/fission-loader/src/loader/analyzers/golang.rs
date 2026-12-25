use crate::loader::reader::ByteReader;
use crate::loader::types::RelocationEntry;
use crate::loader::{FunctionInfo, LoadedBinary};
use crate::prelude::*;
use std::collections::HashMap;
use std::sync::OnceLock;

/// Magic bytes at the start of the `.go.buildinfo` section (Ghidra: GoBuildInfo.java).
/// ISO-8859-1 bytes for "\xff Go buildinf:"
const GO_BUILDINFO_MAGIC: &[u8] = b"\xff Go buildinf:";

const GO_1_2_MAGIC: u32 = 0xfffffffb;
const GO_1_16_MAGIC: u32 = 0xfffffffa;
const GO_1_18_MAGIC: u32 = 0xfffffff0;
const GO_1_20_MAGIC: u32 = 0xfffffff1;

/// Word indices into the runtime's `moduledata`. The fields up to `text` have
/// kept these positions since Go 1.18, the first version with text-relative
/// entry PCs.
mod moduledata_word {
    pub const PC_HEADER: usize = 0;
    pub const FUNCNAMETAB: usize = 1;
    pub const PCLNTABLE: usize = 13;
    pub const FTAB: usize = 16;
    pub const FTAB_LEN: usize = 17;
    pub const FTAB_CAP: usize = 18;
    pub const MINPC: usize = 20;
    pub const MAXPC: usize = 21;
    pub const TEXT: usize = 22;
}

/// The `pcHeader` facts a `moduledata` has to agree with.
struct PclntabLayout {
    header: u64,
    ptr_size: usize,
    nfunc: u64,
    funcname_offset: u64,
    functab_offset: u64,
}

/// How a pointer in the image's data is stored in the file.
#[derive(Clone, Copy)]
enum PointerEncoding {
    /// The address itself.
    Plain,
    /// In the relocation that names the slot; the slot holds no address (an
    /// externally linked ELF PIE with `RELA` relocations).
    Relocated,
    /// A Mach-O chained fixup whose target is an address
    /// (`DYLD_CHAINED_PTR_64`).
    ChainedAddress,
    /// A Mach-O chained fixup whose target is an offset from the image base
    /// (`DYLD_CHAINED_PTR_64_OFFSET`).
    ChainedOffset,
}

/// Parser for Go's runtime.pclntab (Program Counter Line Table)
pub struct GoAnalyzer<'a> {
    binary: &'a LoadedBinary,
    /// The address each relocated slot holds, built on first use.
    relocated_pointers: OnceLock<HashMap<u64, u64>>,
}

impl<'a> GoAnalyzer<'a> {
    pub fn new(binary: &'a LoadedBinary) -> Self {
        Self {
            binary,
            relocated_pointers: OnceLock::new(),
        }
    }

    /// Try to analyze Go-specific metadata and return recovered functions
    pub fn analyze(&self) -> Result<Vec<FunctionInfo>> {
        let pcl_addr = self.find_pclntab_addr()?;
        let Some(data) = self.binary.get_bytes(pcl_addr, 128) else {
            return Err(err!(loader, "Failed to read pclntab header"));
        };

        let magic = self.read_u32(&data, 0);
        match magic {
            GO_1_16_MAGIC | GO_1_18_MAGIC | GO_1_20_MAGIC => {
                self.parse_modern_pclntab(pcl_addr, magic)
            }
            GO_1_2_MAGIC => self.parse_legacy_pclntab(pcl_addr),
            _ => Err(err!(
                loader,
                "Unsupported or invalid Go pclntab magic: 0x{:x}",
                magic
            )),
        }
    }

    fn find_pclntab_addr(&self) -> Result<u64> {
        for section in &self.binary.sections {
            if section.name == ".gopclntab"
                || section.name == "__gopclntab"
                || section.name == "gopclntab"
            {
                return Ok(section.virtual_address);
            }
        }
        // A Windows Go binary has no `.gopclntab` section: the table sits in
        // `.rdata`, and a stripped one has no symbol naming it. Find it by the
        // `pcHeader` that opens it.
        self.scan_for_pclntab_header()
            .ok_or_else(|| err!(loader, "Could not find Go pclntab"))
    }

    /// The address of a `pcHeader` in a readable, non-writable section: a Go
    /// magic, two zero pad bytes, `minLC` (1, 2 or 4) and a pointer size equal
    /// to the image's. The function count that follows must also fit in the
    /// bytes left in the section, so a magic-like word in data is rejected.
    fn scan_for_pclntab_header(&self) -> Option<u64> {
        let ptr_size: u8 = if self.binary.is_64bit { 8 } else { 4 };
        for section in &self.binary.sections {
            if !section.is_readable || section.is_writable {
                continue;
            }
            let size = section
                .file_size
                .min(section.virtual_size.max(section.file_size));
            let Ok(size) = usize::try_from(size) else {
                continue;
            };
            let Some(bytes) = self.binary.view_bytes(section.virtual_address, size) else {
                continue;
            };
            let mut offset = 0usize;
            while offset + 8 + 2 * usize::from(ptr_size) <= bytes.len() {
                let magic = u32::from_le_bytes([
                    bytes[offset],
                    bytes[offset + 1],
                    bytes[offset + 2],
                    bytes[offset + 3],
                ]);
                let known = matches!(
                    magic,
                    GO_1_2_MAGIC | GO_1_16_MAGIC | GO_1_18_MAGIC | GO_1_20_MAGIC
                );
                if known
                    && bytes[offset + 4] == 0
                    && bytes[offset + 5] == 0
                    && matches!(bytes[offset + 6], 1 | 2 | 4)
                    && bytes[offset + 7] == ptr_size
                {
                    let nfunc = self.read_ptr(&bytes[offset..], 8, usize::from(ptr_size));
                    // Every function costs a functab entry of at least two u32s.
                    let remaining = (bytes.len() - offset) as u64;
                    if nfunc > 0 && nfunc.saturating_mul(8) <= remaining {
                        return section.virtual_address.checked_add(offset as u64);
                    }
                }
                offset += 4;
            }
        }
        None
    }

    /// The address that a Go 1.18+ table's entry offsets count from.
    ///
    /// The runtime adds them to `moduledata.text`. `pcHeader.textStart` used to
    /// repeat that value, but the linker has written 0 there since Go 1.26, and
    /// before that the field needed a relocation, so a position-independent
    /// image may not hold it either. `moduledata` is therefore asked first and
    /// `textStart` only when there is none. The start of the text section is
    /// not a substitute: with external linking, C code can precede Go's.
    fn go_text_base(&self, layout: &PclntabLayout, text_start: u64) -> Result<u64> {
        if let Some(moduledata) = self.find_moduledata(layout) {
            return moduledata;
        }
        if text_start != 0
            && self
                .binary
                .executable_section_containing(text_start)
                .is_some()
        {
            return Ok(text_start);
        }
        Err(err!(
            loader,
            "Go pclntab at 0x{:x}: no moduledata names it and pcHeader.textStart (0x{:x}) is not a \
             code address, so its function addresses are unknown",
            layout.header,
            text_start
        ))
    }

    /// Look for the `moduledata` of the table `layout` describes and return its
    /// `text`: `None` when there is no such record, an error when there is one
    /// but adding `text` to an offset does not give the function's address.
    fn find_moduledata(&self, layout: &PclntabLayout) -> Option<Result<u64>> {
        // `ftab` has one entry more than there are functions. Its length and
        // capacity are plain numbers, never relocated, so they are what the
        // search looks for whatever the encoding of the pointers around them.
        let entries = layout.nfunc.checked_add(1)?;
        let step = layout.ptr_size;
        let len_offset = moduledata_word::FTAB_LEN * step;
        let record_size = (moduledata_word::TEXT + 1) * step;
        for section in &self.binary.sections {
            if section.is_executable {
                continue;
            }
            let Some(bytes) = usize::try_from(section.file_size)
                .ok()
                .and_then(|size| self.binary.view_bytes(section.virtual_address, size))
            else {
                continue;
            };
            let mut offset = 0usize;
            while offset + record_size <= bytes.len() {
                if self.read_ptr(bytes, offset + len_offset, step) == entries
                    && self.read_ptr(bytes, offset + moduledata_word::FTAB_CAP * step, step)
                        == entries
                {
                    let record = section.virtual_address.checked_add(offset as u64);
                    if let Some(text) =
                        record.and_then(|record| self.moduledata_text(layout, record))
                    {
                        return Some(text);
                    }
                }
                offset += step;
            }
        }
        None
    }

    /// `moduledata.text` of the record at `record`, if it is a `moduledata` for
    /// `layout`: its pointers to the header, the name table and the function
    /// table must all match under one pointer encoding.
    fn moduledata_text(&self, layout: &PclntabLayout, record: u64) -> Option<Result<u64>> {
        let funcnametab = layout.header.checked_add(layout.funcname_offset)?;
        let functab = layout.header.checked_add(layout.functab_offset)?;
        [
            PointerEncoding::Plain,
            PointerEncoding::Relocated,
            PointerEncoding::ChainedAddress,
            PointerEncoding::ChainedOffset,
        ]
        .into_iter()
        .find_map(|encoding| {
            let word = |index: usize| {
                let slot = record.checked_add((index * layout.ptr_size) as u64)?;
                self.stored_pointer(slot, encoding)
            };
            if word(moduledata_word::PC_HEADER)? != layout.header
                || word(moduledata_word::FUNCNAMETAB)? != funcnametab
                || word(moduledata_word::PCLNTABLE)? != functab
                || word(moduledata_word::FTAB)? != functab
            {
                return None;
            }
            let text = word(moduledata_word::TEXT)?;
            let min_pc = word(moduledata_word::MINPC)?;
            let max_pc = word(moduledata_word::MAXPC)?;
            Some(self.check_text_base(layout, functab, text, min_pc, max_pc))
        })
    }

    /// `text` must be a code address, and the first and the end offset of the
    /// function table must land on `minpc` and `maxpc`, as the runtime itself requires at startup. They do not when
    /// an external linker moved one of several text sections; the offsets then
    /// need the runtime's section map, which is not read here.
    fn check_text_base(
        &self,
        layout: &PclntabLayout,
        functab: u64,
        text: u64,
        min_pc: u64,
        max_pc: u64,
    ) -> Result<u64> {
        if self.binary.executable_section_containing(text).is_none() {
            return Err(err!(
                loader,
                "Go pclntab at 0x{:x}: moduledata's text 0x{:x} is not a code address, so its \
                 function addresses are unknown",
                layout.header,
                text
            ));
        }
        let entry_pc = |index: u64| {
            let entry = functab.checked_add(index.checked_mul(8)?)?;
            let offset = self.binary.read_u32(entry).ok()?;
            text.checked_add(u64::from(offset))
        };
        if entry_pc(0) == Some(min_pc) && entry_pc(layout.nfunc) == Some(max_pc) {
            return Ok(text);
        }
        Err(err!(
            loader,
            "Go pclntab at 0x{:x}: its entry offsets do not span moduledata's 0x{:x}..0x{:x} from \
             text 0x{:x}, so its function addresses are unknown",
            layout.header,
            min_pc,
            max_pc,
            text
        ))
    }

    /// The pointer that the slot at `address` holds once the image is loaded at
    /// its preferred base, reading the slot as `encoding`.
    fn stored_pointer(&self, address: u64, encoding: PointerEncoding) -> Option<u64> {
        // The low 36 bits of a chained rebase are its target, the top bit marks
        // an import instead, and the rest link to the next fixup.
        const CHAINED_TARGET: u64 = (1 << 36) - 1;
        const CHAINED_BIND: u64 = 1 << 63;
        let chained_target = || {
            if !self.binary.is_64bit || !self.binary.format.starts_with("Mach-O") {
                return None;
            }
            let raw = self.binary.read_u64(address).ok()?;
            (raw & CHAINED_BIND == 0).then_some(raw & CHAINED_TARGET)
        };
        match encoding {
            PointerEncoding::Plain => self.binary.read_ptr(address).ok(),
            PointerEncoding::Relocated => self.relocated_pointers().get(&address).copied(),
            PointerEncoding::ChainedAddress => chained_target(),
            PointerEncoding::ChainedOffset => chained_target()?.checked_add(self.binary.image_base),
        }
    }

    /// The relocated slots by address. A hostile file can make every word of a
    /// section look like a `moduledata`, so a slot must not cost a walk over
    /// the relocations.
    fn relocated_pointers(&self) -> &HashMap<u64, u64> {
        self.relocated_pointers.get_or_init(|| {
            let mut pointers = HashMap::with_capacity(self.binary.relocations.len());
            for relocation in self.relocations() {
                let target = relocation
                    .symbol_address
                    .unwrap_or(0)
                    .checked_add_signed(relocation.addend);
                if let Some(target) = target {
                    pointers.entry(relocation.address).or_insert(target);
                }
            }
            pointers
        })
    }

    /// The image's relocations; tests count how many are visited.
    fn relocations(&self) -> impl Iterator<Item = &RelocationEntry> {
        self.binary.relocations.iter().inspect(|_| {
            #[cfg(test)]
            tests::RELOCATIONS_VISITED.with(|visited| visited.set(visited.get() + 1));
        })
    }

    fn parse_modern_pclntab(&self, addr: u64, magic: u32) -> Result<Vec<FunctionInfo>> {
        let ptr_size = if self.binary.is_64bit { 8 } else { 4 };
        let Some(header_data) = self.binary.get_bytes(addr, 128) else {
            return Err(err!(loader, "Failed to read pclntab header"));
        };

        // `pcHeader` is an 8-byte preamble followed by pointer-sized words, so
        // every field offset scales with the pointer size. Go 1.18 added
        // `textStart` after `nfiles`; before it (magic 1.16) the functab holds
        // absolute pointer-sized PCs and `_func` leads with a pointer-sized
        // entry instead of a `u32` offset from the text base.
        let has_text_start = magic != GO_1_16_MAGIC;
        let word = |index: usize| 8 + index * ptr_size;
        let nfunc = self.read_ptr(&header_data, 8, ptr_size) as usize;
        let (header_text_start, funcname_offset, functab_offset) = if has_text_start {
            (
                self.read_ptr(&header_data, word(2), ptr_size),
                self.read_ptr(&header_data, word(3), ptr_size),
                self.read_ptr(&header_data, word(7), ptr_size),
            )
        } else {
            (
                0,
                self.read_ptr(&header_data, word(2), ptr_size),
                self.read_ptr(&header_data, word(6), ptr_size),
            )
        };

        let text_base = if has_text_start {
            let layout = PclntabLayout {
                header: addr,
                ptr_size,
                nfunc: nfunc as u64,
                funcname_offset,
                functab_offset,
            };
            self.go_text_base(&layout, header_text_start)?
        } else {
            0
        };

        let (Some(functab_addr), Some(funcnametab_addr)) = (
            addr.checked_add(functab_offset),
            addr.checked_add(funcname_offset),
        ) else {
            return Err(err!(loader, "Go pclntab table offsets are out of range"));
        };
        let entry_size = if has_text_start { 8 } else { ptr_size * 2 };

        let mut functions = Vec::with_capacity(nfunc.min(100000)); // Sanity limit
        for i in 0..nfunc.min(100000) {
            let Some(entry_ptr) = functab_addr.checked_add((i * entry_size) as u64) else {
                break;
            };
            let Some(ebytes) = self.binary.view_bytes(entry_ptr, entry_size) else {
                break;
            };

            let (pc_off, func_off) = if has_text_start {
                (
                    self.read_u32(ebytes, 0) as u64,
                    self.read_u32(ebytes, 4) as u64,
                )
            } else {
                (
                    self.read_ptr(&ebytes, 0, ptr_size),
                    self.read_ptr(&ebytes, ptr_size, ptr_size),
                )
            };

            let Some(func_pc) = text_base.checked_add(pc_off) else {
                continue;
            };

            // In Go 1.20+, func_off can be relative to the start of the functab area
            // or relative to the start of the pclntab depending on Go version and format.
            // We already confirmed that for Go 1.25 Mach-O, it's relative to functab_addr.
            // Go 1.16 offsets are relative to the pclntab itself.
            let func_struct_base = if has_text_start { functab_addr } else { addr };
            let mut fbytes = func_struct_base
                .checked_add(func_off)
                .and_then(|address| self.binary.view_bytes(address, 16))
                .map(|b| b.to_vec());

            // Validation: the first field of _func is its entry, matching the functab's.
            if has_text_start {
                if let Some(ref fb) = fbytes {
                    let struct_entry_off = self.read_u32(fb, 0) as u64;
                    if struct_entry_off != pc_off && i > 0 {
                        // Try relative to addr
                        if let Some(alt_fb) = addr
                            .checked_add(func_off)
                            .and_then(|address| self.binary.view_bytes(address, 16))
                        {
                            let alt_entry_off = self.read_u32(alt_fb, 0) as u64;
                            if alt_entry_off == pc_off {
                                fbytes = Some(alt_fb.to_vec());
                            }
                        }
                    }
                }
            }

            if let Some(fb) = fbytes {
                // `nameOff` follows the entry: 4 bytes after a `u32` entryOff,
                // a pointer's width after Go 1.16's pointer-sized entry.
                let name_off = self.read_u32(&fb, if has_text_start { 4 } else { ptr_size }) as u64;
                if let Some(name) = funcnametab_addr
                    .checked_add(name_off)
                    .and_then(|address| self.read_string(address))
                {
                    functions.push(FunctionInfo {
                        name,
                        address: func_pc,
                        size: 0,
                        is_export: false,
                        is_import: false,
                        ..Default::default()
                    });
                }
            }
        }

        Ok(functions)
    }

    fn parse_legacy_pclntab(&self, addr: u64) -> Result<Vec<FunctionInfo>> {
        let ptr_size = if self.binary.is_64bit { 8 } else { 4 };
        let Some(header) = self.binary.get_bytes(addr, 16) else {
            return Err(err!(loader, "Failed to read pclntab header"));
        };

        let nfunc = self.read_ptr(&header, 8, ptr_size) as usize;
        let functab_addr = addr.saturating_add(8 + ptr_size as u64);
        // `nfunc` is a count from the file. Reserve only what the file could
        // hold; a header claiming billions would otherwise abort the process.
        let mut functions = Vec::with_capacity(nfunc.min(self.binary.data.as_slice().len() / 8));

        for i in 0..nfunc {
            let Some(entry_addr) = i
                .checked_mul(ptr_size * 2)
                .and_then(|step| functab_addr.checked_add(step as u64))
            else {
                break;
            };
            let Some(ebytes) = self.binary.get_bytes(entry_addr, ptr_size * 2) else {
                break;
            };
            let pc = self.read_ptr(&ebytes, 0, ptr_size);
            let off = self.read_ptr(&ebytes, ptr_size, ptr_size);

            let Some(fbytes) = addr
                .checked_add(off)
                .and_then(|address| self.binary.get_bytes(address, ptr_size + 8))
            else {
                continue;
            };
            let name_off = self.read_ptr(&fbytes, ptr_size, ptr_size);
            if let Some(name) = addr
                .checked_add(name_off)
                .and_then(|address| self.read_string(address))
            {
                functions.push(FunctionInfo {
                    name,
                    address: pc,
                    size: 0,
                    is_export: false,
                    is_import: false,
                    ..Default::default()
                });
            }
        }
        Ok(functions)
    }

    fn read_ptr(&self, data: &[u8], offset: usize, size: usize) -> u64 {
        match size {
            8 => self.read_u64(data, offset),
            4 => self.read_u32(data, offset) as u64,
            _ => 0,
        }
    }

    fn read_u32(&self, data: &[u8], offset: usize) -> u32 {
        ByteReader::new(data, self.binary.endian())
            .u32(offset)
            .unwrap_or(0)
    }

    fn read_u64(&self, data: &[u8], offset: usize) -> u64 {
        ByteReader::new(data, self.binary.endian())
            .u64(offset)
            .unwrap_or(0)
    }

    fn read_string(&self, addr: u64) -> Option<String> {
        let bytes = self.binary.get_bytes(addr, 256)?;
        let mut len = 0;
        while len < bytes.len() && bytes[len] != 0 {
            len += 1;
        }
        if len == 0 {
            return None;
        }
        Some(String::from_utf8_lossy(&bytes[..len]).to_string())
    }

    /// Analyze Go type information from runtime type descriptors
    /// Go preserves reflection data in .rodata/.data sections
    pub fn analyze_types(&self) -> Vec<GoTypeInfo> {
        let mut types = Vec::new();

        // Find .rodata or __rodata section
        let rodata_section = self
            .binary
            .sections
            .iter()
            .find(|s| s.name == ".rodata" || s.name == "__rodata" || s.name == "__DATA_CONST");

        let Some(section) = rodata_section else {
            return types;
        };

        let ptr_size = if self.binary.is_64bit { 8 } else { 4 };
        let Some(data) = self
            .binary
            .view_bytes(section.virtual_address, section.virtual_size as usize)
        else {
            return types;
        };

        // Search for type descriptors
        // Go type header: kind (1 byte) + align (1 byte) + fieldAlign (1 byte) + size (4 bytes) + ...
        // Struct type indicator: kind == 25 (reflect.Struct)
        const KIND_STRUCT: u8 = 25;

        let mut offset = 0;
        while offset + 64 < data.len() {
            // Look for potential struct type descriptor
            let kind = data[offset] & 0x1f; // Lower 5 bits are the kind

            if kind == KIND_STRUCT {
                if let Some(type_info) =
                    self.parse_go_struct_type(section.virtual_address + offset as u64, ptr_size)
                {
                    if !type_info.name.is_empty() && !type_info.fields.is_empty() {
                        types.push(type_info);
                    }
                }
            }
            offset += ptr_size;
        }

        tracing::info!("[GoAnalyzer] Found {} Go struct types", types.len());
        for ty in &types {
            tracing::info!("  - {} with {} fields", ty.name, ty.fields.len());
            for f in &ty.fields {
                tracing::info!("    - {} : {} @ offset {}", f.name, f.type_name, f.offset);
            }
        }

        types
    }

    fn parse_go_struct_type(&self, addr: u64, ptr_size: usize) -> Option<GoTypeInfo> {
        // Go type structure (simplified):
        // offset 0: kind (1 byte, masked with 0x1f)
        // offset 1: align (1 byte)
        // offset 2: fieldAlign (1 byte)
        // offset 4: size (4 bytes for 32-bit, 8 for 64-bit - depends)
        // After base type header, there's name pointer and more

        let header_size = 8 + ptr_size * 4; // Approximate header size
        let Some(data) = self.binary.view_bytes(addr, header_size + 256) else {
            return None;
        };

        let size = if ptr_size == 8 {
            self.read_u64(data, 8) as u32
        } else {
            self.read_u32(data, 4)
        };

        // Try to find struct name - it's usually in a name pointer field
        // The exact offset varies by Go version
        let name_ptr_offset = if ptr_size == 8 { 48 } else { 24 };
        if name_ptr_offset + ptr_size > data.len() {
            return None;
        }

        let name_ptr = self.read_ptr(&data, name_ptr_offset, ptr_size);
        let name = if name_ptr != 0 && name_ptr > self.binary.image_base {
            self.read_go_name(name_ptr).unwrap_or_default()
        } else {
            String::new()
        };

        // Parse struct fields
        // structType has a fields slice after the base type
        let fields = self.parse_go_struct_fields(addr, ptr_size);

        Some(GoTypeInfo { name, size, fields })
    }

    fn parse_go_struct_fields(&self, struct_type_addr: u64, ptr_size: usize) -> Vec<GoFieldInfo> {
        let mut fields = Vec::new();

        // structType layout:
        // - embedded type (rtype)
        // - pkgPath name
        // - fields slice (ptr, len, cap)

        let header_size = if ptr_size == 8 { 96 } else { 48 }; // Approximate
        let Some(header) = self.binary.view_bytes(struct_type_addr, header_size) else {
            return fields;
        };

        // Fields slice is after pkgPath
        let fields_ptr_offset = if ptr_size == 8 { 72 } else { 36 };
        if fields_ptr_offset + ptr_size * 3 > header.len() {
            return fields;
        }

        let fields_ptr = self.read_ptr(&header, fields_ptr_offset, ptr_size);
        let fields_len = self.read_ptr(&header, fields_ptr_offset + ptr_size, ptr_size) as usize;

        if fields_ptr == 0 || fields_len == 0 || fields_len > 100 {
            return fields;
        }

        // Each structField is: name, typ, offset (3 pointers worth)
        let field_size = ptr_size * 3;
        let Some(fields_data) = self.binary.get_bytes(fields_ptr, fields_len * field_size) else {
            return fields;
        };

        for i in 0..fields_len {
            let base = i * field_size;
            if base + field_size > fields_data.len() {
                break;
            }

            let name_ptr = self.read_ptr(&fields_data, base, ptr_size);
            let typ_ptr = self.read_ptr(&fields_data, base + ptr_size, ptr_size);
            let offset_val = self.read_ptr(&fields_data, base + ptr_size * 2, ptr_size);

            let name = if name_ptr != 0 {
                self.read_go_name(name_ptr)
                    .unwrap_or_else(|| format!("field_{}", i))
            } else {
                format!("field_{}", i)
            };

            let type_name = if typ_ptr != 0 {
                self.get_go_type_name(typ_ptr)
                    .unwrap_or_else(|| "unknown".to_string())
            } else {
                "unknown".to_string()
            };

            fields.push(GoFieldInfo {
                name,
                type_name,
                offset: offset_val as u32,
            });
        }

        fields
    }

    fn read_go_name(&self, addr: u64) -> Option<String> {
        // Go names are prefixed with length bytes
        let data = self.binary.get_bytes(addr, 256)?;
        if data.is_empty() {
            return None;
        }

        // `runtime.name`: byte 0 is flags (exported / has-tag / has-pkgpath),
        // then the name's length as a varint, then the name itself. The tag and
        // the package path, when flagged, come *after* the name, so none of the
        // flag bits moves where the length starts.
        let (len, len_bytes) = read_uvarint(&data[1..])?;
        let name_start = 1 + len_bytes;
        let len = usize::try_from(len).ok()?;

        if len == 0 || name_start.checked_add(len)? > data.len() {
            return None;
        }

        Some(String::from_utf8_lossy(&data[name_start..name_start + len]).to_string())
    }

    fn get_go_type_name(&self, typ_ptr: u64) -> Option<String> {
        // Read the type's kind to determine type name
        let data = self.binary.get_bytes(typ_ptr, 64)?;
        let kind = data[0] & 0x1f;

        match kind {
            1 => Some("bool".to_string()),
            2 => Some("int".to_string()),
            3 => Some("int8".to_string()),
            4 => Some("int16".to_string()),
            5 => Some("int32".to_string()),
            6 => Some("int64".to_string()),
            7 => Some("uint".to_string()),
            8 => Some("uint8".to_string()),
            9 => Some("uint16".to_string()),
            10 => Some("uint32".to_string()),
            11 => Some("uint64".to_string()),
            12 => Some("uintptr".to_string()),
            13 => Some("float32".to_string()),
            14 => Some("float64".to_string()),
            15 => Some("complex64".to_string()),
            16 => Some("complex128".to_string()),
            17 => Some("array".to_string()),
            18 => Some("chan".to_string()),
            19 => Some("func".to_string()),
            20 => Some("interface".to_string()),
            21 => Some("map".to_string()),
            22 => Some("*ptr".to_string()),
            23 => Some("slice".to_string()),
            24 => Some("string".to_string()),
            25 => Some("struct".to_string()),
            26 => Some("unsafeptr".to_string()),
            _ => None,
        }
    }

    /// Detect the Go compiler version string from the `.go.buildinfo` section.
    ///
    /// Follows the same format as Ghidra's `GoBuildInfo.java`:
    /// - 14-byte magic `\xff Go buildinf:`
    /// - 1 byte pointer size
    /// - 1 byte flags  (bit 1 = FLAG_INLINE_STRING: version stored inline as varint+bytes)
    /// - version string (inline varint-len + utf8 bytes, or pointer-based for Go <1.18)
    ///
    /// Returns a string like `"go1.22.3"` if found.
    pub fn detect_go_version(&self) -> Option<String> {
        let section_names = [
            ".go.buildinfo",
            "go.buildinfo",
            "go_buildinfo",
            "__go_buildinfo",
        ];
        for section in &self.binary.sections {
            if !section_names.contains(&section.name.as_str()) {
                continue;
            }
            if let Some(data) = self
                .binary
                .view_bytes(section.virtual_address, section.virtual_size as usize)
            {
                if let Some(ver) =
                    Self::parse_buildinfo_version(data, section.virtual_address, self.binary)
                {
                    return Some(ver);
                }
            }
        }
        // PE fallback: scan .data section
        for section in &self.binary.sections {
            if section.name != ".data" && section.name != "__data" {
                continue;
            }
            let vsize = (section.virtual_size as usize).min(65536);
            if let Some(data) = self.binary.view_bytes(section.virtual_address, vsize) {
                if let Some(offset) = Self::find_buildinfo_magic(data) {
                    if let Some(ver) = Self::parse_buildinfo_version(
                        &data[offset..],
                        section.virtual_address.saturating_add(offset as u64),
                        self.binary,
                    ) {
                        return Some(ver);
                    }
                }
            }
        }
        None
    }

    fn find_buildinfo_magic(data: &[u8]) -> Option<usize> {
        let magic = GO_BUILDINFO_MAGIC;
        data.windows(magic.len()).position(|w| w == magic)
    }

    fn parse_buildinfo_version(data: &[u8], _va: u64, _binary: &LoadedBinary) -> Option<String> {
        if data.len() < GO_BUILDINFO_MAGIC.len() + 2 {
            return None;
        }
        if &data[..GO_BUILDINFO_MAGIC.len()] != GO_BUILDINFO_MAGIC {
            return None;
        }
        let ptr_size = data[GO_BUILDINFO_MAGIC.len()] as usize;
        let flags = data[GO_BUILDINFO_MAGIC.len() + 1];
        const FLAG_INLINE_STRING: u8 = 1 << 1;
        let inline = (flags & FLAG_INLINE_STRING) != 0;

        let content_start = GO_BUILDINFO_MAGIC.len() + 2;
        if inline {
            // varint-length-prefixed UTF-8 string is stored after the ver and info pointers
            let inline_start = content_start + 2 * ptr_size;
            if inline_start < data.len() {
                let (ver_str, _) = Self::read_varint_string(&data[inline_start..])?;
                if ver_str.starts_with("go1.") || ver_str.starts_with("devel ") {
                    return Some(ver_str);
                }
            }
        } else {
            // Pointer-based: scan forward for "go1." in a 256-byte window
            let window = &data[content_start..content_start.saturating_add(256).min(data.len())];
            if let Some(pos) = window.windows(4).position(|w| w == b"go1.") {
                // The version ends at a NUL or newline, at 32 bytes, or where
                // the window does -- whichever comes first.
                let tail = &window[pos..];
                let end = tail
                    .iter()
                    .position(|&b| b == 0 || b == b'\n')
                    .unwrap_or(tail.len())
                    .min(32);
                if let Ok(s) = std::str::from_utf8(&tail[..end]) {
                    return Some(s.to_string());
                }
            }
        }
        None
    }

    /// Read a varint-length-prefixed UTF-8 string. Returns (string, bytes_consumed).
    fn read_varint_string(data: &[u8]) -> Option<(String, usize)> {
        let (len, varint_bytes) = Self::read_uvarint(data)?;
        let start = varint_bytes;
        // `len` is an untrusted 64-bit value: `start + len` wrapped in release
        // builds and slipped past the length check with `end < start`.
        let end = start.checked_add(usize::try_from(len).ok()?)?;
        let s = std::str::from_utf8(data.get(start..end)?).ok()?;
        Some((s.to_string(), end))
    }

    /// Decode a protobuf-style unsigned varint. Returns (value, bytes_consumed).
    fn read_uvarint(data: &[u8]) -> Option<(u64, usize)> {
        let mut x: u64 = 0;
        let mut shift: u32 = 0;
        for (i, &b) in data.iter().enumerate() {
            if shift >= 64 {
                return None;
            }
            x |= ((b & 0x7f) as u64) << shift;
            shift += 7;
            if b & 0x80 == 0 {
                return Some((x, i + 1));
            }
        }
        None
    }

    /// Scan .rodata / __rodata for inline GoString structs {*data, len}.
    ///
    /// Equivalent to Ghidra's GolangStringAnalyzer which detects non-null-
    /// terminated Go strings so decompiled code shows string content instead
    /// of raw pointer/length pairs.
    ///
    /// Returns a map of struct_address → string_content for all detected
    /// GoString instances.  Callers should register these in `global_symbols`
    /// so the decompiler can emit readable names.
    pub fn scan_go_strings(&self) -> HashMap<u64, String> {
        let mut results = HashMap::new();
        let image_base = self.binary.image_base;
        let is_64bit = self.binary.is_64bit;
        let ptr_size = if is_64bit { 8usize } else { 4usize };
        let struct_size = ptr_size * 2; // {ptr, len}

        let section_views: Vec<(u64, u64, &[u8])> = self
            .binary
            .sections
            .iter()
            .filter_map(|s| {
                let data = self
                    .binary
                    .view_bytes(s.virtual_address, s.virtual_size as usize)?;
                Some((s.virtual_address, s.virtual_address + s.virtual_size, data))
            })
            .collect();

        for section in &self.binary.sections {
            // Only scan readable, non-executable data sections
            if section.is_executable {
                continue;
            }
            let name = section.name.as_str();
            let is_rodata = name.contains("rodata")
                || name == ".rdata"
                || name == "__rodata"
                || name == ".data";
            if !is_rodata {
                continue;
            }

            let va = section.virtual_address;
            let vsize = section.virtual_size as usize;
            if vsize < struct_size {
                continue;
            }

            let Some(data) = self.binary.view_bytes(va, vsize) else {
                continue;
            };

            let mut offset = 0usize;
            while offset + struct_size <= data.len() {
                // Read pointer and length
                let (ptr_val, len_val): (u64, u64) = if is_64bit {
                    let p = self.read_u64(data, offset);
                    let l = self.read_u64(data, offset + 8);
                    (p, l)
                } else {
                    let p = self.read_u32(data, offset) as u64;
                    let l = self.read_u32(data, offset + 4) as u64;
                    (p, l)
                };

                // Sanity-check: ptr must point somewhere in the binary, len reasonable
                let ptr_valid =
                    ptr_val >= image_base && ptr_val < image_base + 0x1000_0000 && ptr_val != 0;
                let len_valid = len_val >= 4 && len_val < 4096;

                if ptr_valid && len_valid {
                    // Try to read the string content using pre-built section views (zero-copy)
                    let idx = section_views.binary_search_by(|&(start, end, _)| {
                        if ptr_val < start {
                            std::cmp::Ordering::Greater
                        } else if ptr_val >= end {
                            std::cmp::Ordering::Less
                        } else {
                            std::cmp::Ordering::Equal
                        }
                    });
                    if let Ok(i) = idx {
                        let (start, _, sec_data) = &section_views[i];
                        let offset_in_sec = (ptr_val - start) as usize;
                        if offset_in_sec + len_val as usize <= sec_data.len() {
                            let str_bytes =
                                &sec_data[offset_in_sec..offset_in_sec + len_val as usize];
                            if let Ok(s) = std::str::from_utf8(str_bytes) {
                                // Valid UTF-8 GoString found
                                let struct_addr = va + offset as u64;
                                let label = format!("GoStr_{:x}", struct_addr);
                                // Store as "GoStr_<addr>":"<content>" entry
                                let display = format!("\"{}\"", s.escape_default());
                                results.insert(struct_addr, display);
                                let _ = label; // will be used by caller as key
                            }
                        }
                    }
                }

                offset += ptr_size; // slide by pointer-size for overlapping scan
            }
        }

        results
    }
}

/// Go type information
#[derive(Debug, Clone)]
pub struct GoTypeInfo {
    pub name: String,
    pub size: u32,
    pub fields: Vec<GoFieldInfo>,
}

/// Go struct field information
#[derive(Debug, Clone)]
pub struct GoFieldInfo {
    pub name: String,
    pub type_name: String,
    pub offset: u32,
}

impl GoTypeInfo {
    /// Convert to InferredTypeInfo for integration with decompiler
    pub fn to_inferred_type(&self) -> crate::loader::types::InferredTypeInfo {
        crate::loader::types::InferredTypeInfo {
            name: self.name.clone(),
            mangled_name: String::new(),
            kind: "Struct".to_string(),
            source: "go".to_string(),
            fields: self
                .fields
                .iter()
                .map(|f| crate::loader::types::InferredFieldInfo {
                    name: f.name.clone(),
                    type_name: f.type_name.clone(),
                    offset: f.offset,
                    size: 0,
                })
                .collect(),
            size: self.size,
            metadata_address: 0,
            vtables: Vec::new(),
            bases: Vec::new(),
        }
    }
}

/// Decode an unsigned LEB128 varint (Go's `binary.Uvarint`): the value and how
/// many bytes it took. `None` if the input ends first or it is longer than a
/// u64 allows.
fn read_uvarint(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut value = 0u64;
    for (i, byte) in bytes.iter().take(10).enumerate() {
        value |= u64::from(byte & 0x7f).checked_shl(7 * i as u32)?;
        if byte & 0x80 == 0 {
            return Some((value, i + 1));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
    use std::cell::Cell;

    thread_local! {
        /// Relocation entries the analyzer has looked at on this thread.
        pub(super) static RELOCATIONS_VISITED: Cell<usize> = const { Cell::new(0) };
    }

    /// Load the committed Go fixture (`fixtures/go_hello.go`, go1.25.5) and
    /// verify that detect_go_version() reads its version. This read a binary
    /// from `/tmp/go_test_bin` that only one machine ever had, and skipped
    /// everywhere else.
    #[test]
    fn test_detect_go_version_real_binary() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/go_hello_linux_amd64.elf");
        let binary = LoadedBinary::from_file(&path).expect("should load the committed Go fixture");

        eprintln!("format: {}", binary.format);
        eprintln!("go_version: {:?}", binary.go_version);

        let ver = binary.go_version.as_deref().unwrap_or("");
        assert_eq!(ver, "go1.25.5", "the fixture was built with go1.25.5");
        eprintln!("detected Go version: {}", ver);

        // Verify GoAnalyzer also sees it directly
        let analyzer = GoAnalyzer::new(&binary);
        let detected = analyzer.detect_go_version();
        assert_eq!(detected.as_deref(), binary.go_version.as_deref());
    }

    #[test]
    fn scan_go_strings_respects_big_endian_target() {
        let mut data = vec![0u8; 0x30];
        data[0..8].copy_from_slice(&0x1020u64.to_be_bytes());
        data[8..16].copy_from_slice(&5u64.to_be_bytes());
        data[0x20..0x25].copy_from_slice(b"hello");

        let binary = LoadedBinaryBuilder::new(
            "big-endian-go-string-test".to_string(),
            DataBuffer::Heap(data),
        )
        .format("ELF")
        .image_base(0x1000)
        .arch_spec("MIPS:BE:64:default")
        .is_64bit(true)
        .add_section(SectionInfo {
            name: ".rodata".to_string(),
            virtual_address: 0x1000,
            virtual_size: 0x30,
            file_offset: 0,
            file_size: 0x30,
            is_executable: false,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("synthetic big-endian Go binary should build");

        let strings = GoAnalyzer::new(&binary).scan_go_strings();
        assert_eq!(strings.get(&0x1000), Some(&"\"hello\"".to_string()));
    }

    /// A binary whose `.rodata` is `bytes`, mapped at 0x1000, 0x200 bytes long.
    fn binary_with_rodata(bytes: &[u8]) -> LoadedBinary {
        let mut data = vec![0u8; 0x200];
        data[..bytes.len()].copy_from_slice(bytes);
        LoadedBinaryBuilder::new("go-name-test".to_string(), DataBuffer::Heap(data))
            .format("ELF")
            .image_base(0x1000)
            .arch_spec("x86:LE:64:default")
            .is_64bit(true)
            .add_section(SectionInfo {
                name: ".rodata".to_string(),
                virtual_address: 0x1000,
                virtual_size: 0x200,
                file_offset: 0,
                file_size: 0x200,
                is_executable: false,
                is_readable: true,
                is_writable: false,
            })
            .build()
            .expect("synthetic Go binary should build")
    }

    fn read_name(bytes: &[u8]) -> Option<String> {
        let binary = binary_with_rodata(bytes);
        GoAnalyzer::new(&binary).read_go_name(0x1000)
    }

    /// A `runtime.name` is a flags byte, then the name's length as a varint,
    /// then the name; the package path and tag follow. The reader took the
    /// flags byte for the length whenever the pkgpath bit was clear, so an
    /// unexported name (flags 0) came back `None` and an exported one (flags 1)
    /// came back as one stray byte.
    #[test]
    fn a_go_name_is_flags_then_a_varint_length_then_the_text() {
        // flags 0: not exported, no tag, no package path.
        assert_eq!(
            read_name(&[0x00, 3, b'f', b'o', b'o']).as_deref(),
            Some("foo")
        );
        // flags 1: exported.
        assert_eq!(
            read_name(&[0x01, 3, b'F', b'o', b'o']).as_deref(),
            Some("Foo")
        );
        // flags 2: has a tag, which follows the name and is not part of it.
        assert_eq!(
            read_name(&[0x02, 3, b'b', b'a', b'z', 2, b'h', b'i']).as_deref(),
            Some("baz")
        );
        // flags 4: has a package path, which also follows the name.
        assert_eq!(
            read_name(&[0x04, 3, b'b', b'a', b'r', 0, 0, 0, 0, 0]).as_deref(),
            Some("bar")
        );
    }

    #[test]
    fn a_go_name_longer_than_127_bytes_has_a_two_byte_length() {
        let mut bytes = vec![0x00, 0xC8, 0x01]; // varint 200
        bytes.extend(std::iter::repeat_n(b'x', 200));
        let name = read_name(&bytes).expect("a 200-byte name");
        assert_eq!(name.len(), 200);
        assert!(name.bytes().all(|b| b == b'x'));
    }

    #[test]
    fn an_empty_or_truncated_go_name_is_none() {
        // Positive control for the cases above: a zero length has no name, and a
        // length that runs past the readable bytes is refused, not clipped.
        assert_eq!(read_name(&[0x00, 0]), None);
        assert_eq!(read_name(&[0x00, 0xFF, 0x7F]), None); // varint 16383 > 256
    }

    /// A synthetic `.gopclntab` at 0x1000 holding one function, laid out the
    /// way the Go runtime does for `magic` and `ptr_size`:
    /// - Go 1.18+: `nfunc, nfiles, textStart, funcnameOffset, cuOffset,
    ///   filetabOffset, pctabOffset, pclnOffset` after an 8-byte preamble;
    ///   functab entries are `u32` offsets from `textStart`.
    /// - Go 1.16/1.17: no `textStart`; functab entries are pointer-sized
    ///   absolute PCs and `_func` starts with a pointer-sized entry.
    ///
    /// `.text` is a section of its own, which `textStart` has to point into.
    ///
    /// Returns the analyzer's result for `main.f` at `text + 0x10`.
    fn pclntab_function(magic: u32, ptr_size: usize) -> Vec<FunctionInfo> {
        pclntab_function_in(magic, ptr_size, ".gopclntab", 0, "ELF")
    }

    /// The same table placed `lead` bytes into a section called `section_name`
    /// of a `format` image: a stripped Windows binary has no `.gopclntab`.
    fn pclntab_function_in(
        magic: u32,
        ptr_size: usize,
        section_name: &str,
        lead: usize,
        format: &str,
    ) -> Vec<FunctionInfo> {
        const SECTION: usize = 0x400;
        const TEXT: u64 = 0x40_1000;
        let put = |data: &mut Vec<u8>, off: usize, value: u64, size: usize| {
            data[off..off + size].copy_from_slice(&value.to_le_bytes()[..size]);
        };
        let modern = magic != GO_1_16_MAGIC;
        let mut data = vec![0u8; SECTION];
        data[0..4].copy_from_slice(&magic.to_le_bytes());
        data[6] = 1; // minLC
        data[7] = ptr_size as u8;
        put(&mut data, 8, 1, ptr_size); // nfunc
        put(&mut data, 8 + ptr_size, 1, ptr_size); // nfiles
        let funcname_off = 0x100u64;
        let pcln_off = 0x200u64;
        if modern {
            put(&mut data, 8 + 2 * ptr_size, TEXT, ptr_size);
            put(&mut data, 8 + 3 * ptr_size, funcname_off, ptr_size);
            put(&mut data, 8 + 7 * ptr_size, pcln_off, ptr_size);
            // functab: { entryOff: 0x10, funcOff: 0x20 } -> _func at pcln + 0x20
            put(&mut data, 0x200, 0x10, 4);
            put(&mut data, 0x204, 0x20, 4);
            put(&mut data, 0x220, 0x10, 4); // _func.entryOff
            put(&mut data, 0x224, 0, 4); // _func.nameOff
        } else {
            put(&mut data, 8 + 2 * ptr_size, funcname_off, ptr_size);
            put(&mut data, 8 + 6 * ptr_size, pcln_off, ptr_size);
            // functab: { entry: TEXT + 0x10, funcoff: 0x120 } -> _func at pclntab + 0x120
            put(&mut data, 0x200, TEXT + 0x10, ptr_size);
            put(&mut data, 0x200 + ptr_size, 0x120, ptr_size);
            put(&mut data, 0x120, TEXT + 0x10, ptr_size); // _func.entry
            put(&mut data, 0x120 + ptr_size, 0, 4); // _func.nameoff
        }
        data[0x100..0x107].copy_from_slice(b"main.f\0");
        let mut padded = vec![0u8; lead];
        padded.extend_from_slice(&data);
        let data = padded;

        let binary =
            LoadedBinaryBuilder::new("go-pclntab-test".to_string(), DataBuffer::Heap(data))
                .format(format)
                .image_base(0x1000)
                .arch_spec(if ptr_size == 8 {
                    "x86:LE:64:default"
                } else {
                    "x86:LE:32:default"
                })
                .is_64bit(ptr_size == 8)
                .add_section(SectionInfo {
                    name: section_name.to_string(),
                    virtual_address: 0x1000,
                    virtual_size: (lead + SECTION) as u64,
                    file_offset: 0,
                    file_size: (lead + SECTION) as u64,
                    is_executable: false,
                    is_readable: true,
                    is_writable: false,
                })
                .add_section(text_section(TEXT))
                .build()
                .expect("synthetic pclntab binary should build");
        GoAnalyzer::new(&binary)
            .analyze()
            .expect("synthetic pclntab should parse")
    }

    /// A Go binary built for Windows keeps its table in `.rdata` (and a
    /// stripped one has no symbol naming it), so the table has to be found by
    /// its header. Without that, `-s -w` Windows Go binaries had every runtime
    /// function unnamed.
    #[test]
    fn a_pclntab_in_a_pe_data_section_is_found_by_its_header() {
        for (magic, ptr) in [
            (GO_1_20_MAGIC, 8usize),
            (GO_1_18_MAGIC, 8),
            (GO_1_16_MAGIC, 8),
            (GO_1_18_MAGIC, 4),
        ] {
            let functions = pclntab_function_in(magic, ptr, ".rdata", 0x40, "PE");
            assert_main_f(&functions);
        }
    }

    #[test]
    fn a_section_without_a_pclntab_header_is_not_mistaken_for_one() {
        // Only the magic, with a pointer size that contradicts the image.
        let mut data = vec![0u8; 0x400];
        data[0x40..0x44].copy_from_slice(&GO_1_20_MAGIC.to_le_bytes());
        data[0x46] = 1;
        data[0x47] = 4; // 32-bit pointers in a 64-bit image
        let binary = LoadedBinaryBuilder::new("not-go".to_string(), DataBuffer::Heap(data))
            .format("PE")
            .image_base(0x1000)
            .arch_spec("x86:LE:64:default")
            .is_64bit(true)
            .add_section(SectionInfo {
                name: ".rdata".to_string(),
                virtual_address: 0x1000,
                virtual_size: 0x400,
                file_offset: 0,
                file_size: 0x400,
                is_executable: false,
                is_readable: true,
                is_writable: false,
            })
            .build()
            .expect("build");
        assert!(GoAnalyzer::new(&binary).analyze().is_err());
    }

    fn assert_main_f(functions: &[FunctionInfo]) {
        assert_eq!(functions.len(), 1, "{functions:?}");
        assert_eq!(functions[0].name, "main.f");
        assert_eq!(functions[0].address, 0x40_1010);
    }

    #[test]
    fn go_1_18_pclntab_64_bit_recovers_its_function() {
        assert_main_f(&pclntab_function(GO_1_18_MAGIC, 8));
    }

    #[test]
    fn go_1_20_pclntab_64_bit_recovers_its_function() {
        assert_main_f(&pclntab_function(GO_1_20_MAGIC, 8));
    }

    #[test]
    fn go_1_18_pclntab_32_bit_scales_its_header_offsets_by_pointer_size() {
        assert_main_f(&pclntab_function(GO_1_18_MAGIC, 4));
    }

    #[test]
    fn go_1_16_pclntab_has_no_text_start_and_absolute_pcs() {
        assert_main_f(&pclntab_function(GO_1_16_MAGIC, 8));
    }

    #[test]
    fn go_1_16_pclntab_32_bit() {
        assert_main_f(&pclntab_function(GO_1_16_MAGIC, 4));
    }

    /// A code section at `address` with no bytes in the file.
    fn text_section(address: u64) -> SectionInfo {
        SectionInfo {
            name: ".text".to_string(),
            virtual_address: address,
            virtual_size: 0x1000,
            file_offset: 0,
            file_size: 0,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        }
    }

    /// How a [`ModuleImage`] writes the pointers of its `moduledata`.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Stored {
        Plain,
        /// Zero in the slot, the address in a relocation's addend.
        Relocation,
        /// The address, with chain links in the bits above it.
        ChainedAddress,
        /// The offset from the image base, with chain links above it.
        ChainedOffset,
    }

    /// A Go 1.20+ image of two functions, `main.f` at `text + 0x10` and
    /// `main.g` at `text + 0x40`, whose table is described by a `moduledata` in
    /// a writable section. Go's text starts 0x200 bytes into the text section,
    /// as it does when an external linker puts C startup code first.
    struct ModuleImage {
        format: &'static str,
        arch: &'static str,
        ptr_size: usize,
        big_endian: bool,
        text_start: u64,
        stored: Stored,
        /// Added to `moduledata.maxpc`.
        max_pc_error: u64,
        has_moduledata: bool,
        /// `moduledata.text`.
        module_text: u64,
        /// Where the `moduledata` is in its section.
        record: usize,
        /// Fill the rest of that section with the function count plus one, so
        /// every word before the `moduledata` passes for the start of another.
        decoys: bool,
        /// Where the section of the `moduledata` is mapped.
        data_address: u64,
        /// The header's offsets of the name and function tables.
        funcname_offset: u64,
        functab_offset: u64,
    }

    impl ModuleImage {
        const BASE: u64 = 0x1_0000;
        const PCLNTAB: u64 = Self::BASE + 0x1000;
        const DATA: u64 = Self::BASE + 0x2000;
        const CODE: u64 = Self::BASE + 0x3000;
        const TEXT: u64 = Self::CODE + 0x200;

        fn new(format: &'static str) -> Self {
            Self {
                format,
                arch: "x86:LE:64:default",
                ptr_size: 8,
                big_endian: false,
                text_start: 0,
                stored: Stored::Plain,
                max_pc_error: 0,
                has_moduledata: true,
                module_text: Self::TEXT,
                record: 0x40,
                decoys: false,
                data_address: Self::DATA,
                funcname_offset: 0x100,
                functab_offset: 0x200,
            }
        }

        fn put(&self, data: &mut [u8], offset: usize, value: u64, size: usize) {
            let mut bytes = value.to_le_bytes()[..size].to_vec();
            if self.big_endian {
                bytes.reverse();
            }
            data[offset..offset + size].copy_from_slice(&bytes);
        }

        fn analyze(&self) -> Result<Vec<FunctionInfo>> {
            const FUNCNAMES: u64 = 0x100;
            const FUNCTAB: u64 = 0x200;
            const END: u64 = 0x80;
            let ptr = self.ptr_size;

            let mut data = vec![0u8; 0x800];
            self.put(&mut data, 0, u64::from(GO_1_20_MAGIC), 4);
            data[6] = 1; // minLC
            data[7] = ptr as u8;
            for (index, value) in [
                (0, 2),
                (1, 1),
                (2, self.text_start),
                (3, self.funcname_offset),
                (7, self.functab_offset),
            ] {
                self.put(&mut data, 8 + index * ptr, value, ptr);
            }
            data[0x100..0x10e].copy_from_slice(b"main.f\0main.g\0");
            // functab { entryOff, funcOff } per function, then the end offset.
            for (offset, value) in [
                (0x200, 0x10),
                (0x204, 0x40),
                (0x208, 0x40),
                (0x20c, 0x60),
                (0x210, END),
                // _func { entryOff, nameOff }
                (0x240, 0x10),
                (0x244, 0),
                (0x260, 0x40),
                (0x264, 7),
            ] {
                self.put(&mut data, offset, value, 4);
            }

            if self.decoys {
                for offset in (0x400..0x800).step_by(ptr) {
                    self.put(&mut data, offset, 3, ptr);
                }
            }
            let mut relocations = Vec::new();
            if self.has_moduledata {
                let functab = Self::PCLNTAB + FUNCTAB;
                for (index, pointer) in [
                    (0, Self::PCLNTAB),
                    (1, Self::PCLNTAB + FUNCNAMES),
                    (13, functab),
                    (16, functab),
                    (20, self.module_text + 0x10),
                    (21, self.module_text + END + self.max_pc_error),
                    (22, self.module_text),
                ] {
                    let slot = self.record + index * ptr;
                    let chain = 0x0010_0000_0000_0000u64;
                    let value = match self.stored {
                        Stored::Plain => pointer,
                        Stored::Relocation => 0,
                        Stored::ChainedAddress => chain | pointer,
                        Stored::ChainedOffset => chain | (pointer - Self::BASE),
                    };
                    self.put(&mut data, 0x400 + slot, value, ptr);
                    if self.stored == Stored::Relocation {
                        relocations.push(RelocationEntry {
                            address: self.data_address + slot as u64,
                            r_type: 8,
                            size: ptr as u8,
                            addend: pointer as i64,
                            symbol_name: None,
                            symbol_address: None,
                        });
                    }
                }
                for index in [17, 18] {
                    self.put(&mut data, 0x400 + self.record + index * ptr, 3, ptr);
                }
            }

            let section = |name: &str, virtual_address, file_offset, is_writable| SectionInfo {
                name: name.to_string(),
                virtual_address,
                virtual_size: 0x400,
                file_offset,
                file_size: 0x400,
                is_executable: false,
                is_readable: true,
                is_writable,
            };
            let table_section = if self.format == "PE" {
                ".rdata"
            } else {
                ".gopclntab"
            };
            let binary =
                LoadedBinaryBuilder::new("go-module-test".to_string(), DataBuffer::Heap(data))
                    .format(self.format)
                    .image_base(Self::BASE)
                    .arch_spec(self.arch)
                    .is_64bit(ptr == 8)
                    .add_section(section(table_section, Self::PCLNTAB, 0, false))
                    .add_section(section(".data", self.data_address, 0x400, true))
                    .add_section(text_section(Self::CODE))
                    .add_relocations(relocations)
                    .build()
                    .expect("synthetic Go image should build");
            GoAnalyzer::new(&binary).analyze()
        }

        #[track_caller]
        fn assert_functions(&self) {
            let found: Vec<_> = self
                .analyze()
                .expect("the text base is known")
                .into_iter()
                .map(|function| (function.name, function.address))
                .collect();
            assert_eq!(
                found,
                [
                    ("main.f".to_string(), Self::TEXT + 0x10),
                    ("main.g".to_string(), Self::TEXT + 0x40),
                ]
            );
        }
    }

    /// Go 1.26 stopped storing `textStart`. Taking its 0 for the base put
    /// every name at a bare offset from address 0.
    #[test]
    fn a_zero_text_start_is_replaced_by_the_moduledata_text() {
        for format in ["ELF", "PE", "Mach-O"] {
            ModuleImage::new(format).assert_functions();
        }
    }

    #[test]
    fn the_moduledata_text_is_read_at_the_images_width_and_byte_order() {
        ModuleImage {
            arch: "x86:LE:32:default",
            ptr_size: 4,
            ..ModuleImage::new("ELF")
        }
        .assert_functions();
        ModuleImage {
            arch: "MIPS:BE:64:default",
            big_endian: true,
            ..ModuleImage::new("ELF")
        }
        .assert_functions();
    }

    /// An externally linked ELF PIE leaves the slots zero and keeps the
    /// addresses in its `RELA` relocations.
    #[test]
    fn a_moduledata_whose_pointers_are_relocations_is_read_through_them() {
        ModuleImage {
            stored: Stored::Relocation,
            ..ModuleImage::new("ELF")
        }
        .assert_functions();
    }

    #[test]
    fn a_moduledata_of_mach_o_chained_fixups_is_decoded() {
        for stored in [Stored::ChainedAddress, Stored::ChainedOffset] {
            ModuleImage {
                stored,
                ..ModuleImage::new("Mach-O")
            }
            .assert_functions();
        }
    }

    /// Before Go 1.26 `textStart` was a relocated field: in a
    /// position-independent image the file can hold an encoded pointer there.
    #[test]
    fn the_moduledata_text_wins_over_an_unrelocated_text_start() {
        ModuleImage {
            text_start: 0x0010_0000_0000_3200,
            stored: Stored::ChainedOffset,
            ..ModuleImage::new("Mach-O")
        }
        .assert_functions();
    }

    #[test]
    fn a_text_start_in_code_is_used_when_there_is_no_moduledata() {
        ModuleImage {
            text_start: ModuleImage::TEXT,
            has_moduledata: false,
            ..ModuleImage::new("ELF")
        }
        .assert_functions();
    }

    #[test]
    fn an_unknown_text_base_yields_no_names() {
        for text_start in [0, 0x0010_0000_0000_3200] {
            let image = ModuleImage {
                text_start,
                has_moduledata: false,
                ..ModuleImage::new("ELF")
            };
            let error = image.analyze().expect_err("no base, no names").to_string();
            assert!(error.contains("addresses are unknown"), "{error}");
        }
    }

    /// `maxpc` disagrees with `text` plus the table's end offset when the
    /// linker moved a text section, so the offsets are not linear.
    #[test]
    fn a_moduledata_that_the_offsets_do_not_span_yields_no_names() {
        let image = ModuleImage {
            text_start: ModuleImage::TEXT,
            max_pc_error: 0x100,
            ..ModuleImage::new("ELF")
        };
        let error = image.analyze().expect_err("not linear").to_string();
        assert!(error.contains("do not span"), "{error}");
    }

    /// Records whose counts match the table but whose pointers do not.
    #[test]
    fn decoys_before_the_moduledata_are_passed_over() {
        ModuleImage {
            decoys: true,
            ..ModuleImage::new("ELF")
        }
        .assert_functions();
    }

    /// A section full of candidates used to cost one walk over all relocations
    /// per candidate: quadratic in the size of a hostile file.
    #[test]
    fn many_moduledata_candidates_visit_each_relocation_once() {
        RELOCATIONS_VISITED.with(|visited| visited.set(0));
        ModuleImage {
            decoys: true,
            record: 0x300, // 96 candidates before it
            stored: Stored::Relocation,
            ..ModuleImage::new("ELF")
        }
        .assert_functions();
        // The image has one relocation per pointer of its moduledata.
        assert_eq!(RELOCATIONS_VISITED.with(Cell::get), 7);
    }

    #[test]
    fn a_moduledata_text_outside_code_yields_no_names() {
        // minpc and maxpc follow the text, so only the section check can
        // reject it.
        let image = ModuleImage {
            text_start: ModuleImage::TEXT,
            module_text: ModuleImage::DATA,
            ..ModuleImage::new("ELF")
        };
        let error = image.analyze().expect_err("not code").to_string();
        assert!(error.contains("not a code address"), "{error}");
    }

    /// Sums of file-controlled values that pass `u64::MAX` are refused; they
    /// panicked in debug builds and wrapped in release builds.
    #[test]
    fn overflowing_table_offsets_yield_no_names() {
        for (funcname_offset, functab_offset) in [(u64::MAX, 0x200), (0x100, u64::MAX)] {
            let image = ModuleImage {
                text_start: ModuleImage::TEXT,
                has_moduledata: false,
                funcname_offset,
                functab_offset,
                ..ModuleImage::new("ELF")
            };
            let error = image.analyze().expect_err("out of range").to_string();
            assert!(error.contains("out of range"), "{error}");
        }
    }

    #[test]
    fn candidates_at_the_top_of_the_address_space_are_refused() {
        let image = ModuleImage {
            has_moduledata: false,
            decoys: true,
            data_address: u64::MAX - 0xff,
            ..ModuleImage::new("ELF")
        };
        let error = image.analyze().expect_err("no base").to_string();
        assert!(error.contains("addresses are unknown"), "{error}");
    }

    /// A `\xff Go buildinf:` header for 64-bit pointers followed by `tail`.
    fn buildinfo(flags: u8, tail: &[u8]) -> Vec<u8> {
        let mut data = GO_BUILDINFO_MAGIC.to_vec();
        data.push(8); // pointer size
        data.push(flags);
        if flags & 2 != 0 {
            data.extend([0u8; 16]); // the two unused pointer slots
        }
        data.extend_from_slice(tail);
        data
    }

    fn version_of(data: &[u8]) -> Option<String> {
        let binary = LoadedBinaryBuilder::new("go".to_string(), DataBuffer::Heap(Vec::new()))
            .build()
            .expect("empty binary");
        GoAnalyzer::parse_buildinfo_version(data, 0, &binary)
    }

    #[test]
    fn inline_buildinfo_version_is_read() {
        let mut tail = vec![8u8];
        tail.extend_from_slice(b"go1.22.3");
        assert_eq!(
            version_of(&buildinfo(2, &tail)).as_deref(),
            Some("go1.22.3")
        );
    }

    /// A ten-byte uvarint encoding `u64::MAX` as the string length: `start +
    /// len` overflowed (debug) or wrapped to `end < start` and indexed
    /// `data[10..9]` (release).
    #[test]
    fn inline_buildinfo_with_an_overflowing_length_is_ignored() {
        let mut tail = vec![0xffu8; 9];
        tail.push(0x01);
        tail.extend_from_slice(b"go1.22.3 and some padding");
        assert_eq!(version_of(&buildinfo(2, &tail)), None);
    }

    #[test]
    fn inline_buildinfo_with_a_length_past_the_data_is_ignored() {
        assert_eq!(version_of(&buildinfo(2, &[200, b'g', b'o'])), None);
    }

    /// Pointer-style header: the version is found by scanning, and may run to
    /// the end of the data with no terminator. The reader used to take 32
    /// bytes regardless and index past the end.
    #[test]
    fn scanned_buildinfo_version_may_end_where_the_data_does() {
        assert_eq!(
            version_of(&buildinfo(0, b"\0\0go1.21")).as_deref(),
            Some("go1.21")
        );
        assert_eq!(
            version_of(&buildinfo(0, b"go1.20.5\0tail")).as_deref(),
            Some("go1.20.5")
        );
    }
}
