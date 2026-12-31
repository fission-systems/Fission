use super::*;

impl<'a> PreviewBuilder<'a> {
    pub(in crate::midend::builder) fn try_global_lvalue(
        &self,
        op: &PcodeOp,
        ptr: &Varnode,
    ) -> Option<String> {
        if let Some(name) = self.relocation_name_for_pcode_op(op.address) {
            return Some(name);
        }
        if let Some(name) = self.resolve_relocated_pointer_symbol(ptr, 16) {
            return Some(name);
        }
        let addr = self.resolve_global_address(ptr, 16)?;
        self.options.global_names.get(&addr).cloned()
    }

    pub(in crate::midend) fn nir_type_byte_size(&self, ty: &NirType) -> Option<u64> {
        match ty {
            NirType::Bool => Some(1),
            NirType::Int { bits, .. } | NirType::Float { bits } => {
                (bits % 8 == 0).then(|| u64::from(*bits / 8))
            }
            NirType::Ptr(_) => Some(u64::from(self.options.pointer_size)),
            NirType::Aggregate { size, .. } => Some(u64::from(*size)),
            NirType::Vector(shape) => Some(shape.bytes() as u64),
            NirType::Unknown => None,
        }
    }

    fn global_lvalue_at_zero_offset(
        &self,
        name: String,
        global_size: Option<u64>,
        ty: NirType,
    ) -> PreHirLValue {
        // When the backing global has a known size that differs from the
        // store width (e.g. a 4-byte `str w0` into a 16-byte array), keep a
        // typed dereference of `&global` rather than assigning the whole
        // object and corrupting trailing bytes.
        if global_size.is_some_and(|size| {
            size > 0
                && self
                    .nir_type_byte_size(&ty)
                    .is_some_and(|store_bytes| store_bytes != size)
        }) {
            PreHirLValue::Deref {
                ptr: Box::new(PreHirExpr::AddressOfGlobal(name)),
                ty,
            }
        } else {
            PreHirLValue::Var(name)
        }
    }

    pub(in crate::midend::builder) fn try_global_memory_lvalue(
        &self,
        op: &PcodeOp,
        ptr: &Varnode,
        ty: NirType,
    ) -> Option<PreHirLValue> {
        if let Some(name) = self.relocation_name_for_pcode_op(op.address) {
            let global_size = self
                .resolve_global_address(ptr, 16)
                .and_then(|addr| self.options.global_sizes.get(&addr).copied());
            return Some(self.global_lvalue_at_zero_offset(name, global_size, ty));
        }
        if let Some(global) = self.resolve_relocated_pointer(ptr, 16) {
            return Some(if global.byte_offset == 0 {
                self.global_lvalue_at_zero_offset(global.name, global.global_size, ty)
            } else {
                PreHirLValue::Deref {
                    ptr: Box::new(PreHirExpr::PtrOffset {
                        base: Box::new(PreHirExpr::AddressOfGlobal(global.name)),
                        offset: global.byte_offset,
                    }),
                    ty,
                }
            });
        }
        let addr = self.resolve_global_address(ptr, 16)?;
        let global_size = self.options.global_sizes.get(&addr).copied();
        self.options
            .global_names
            .get(&addr)
            .cloned()
            .map(|name| self.global_lvalue_at_zero_offset(name, global_size, ty))
    }

    fn resolve_relocated_pointer_symbol(&self, ptr: &Varnode, budget: usize) -> Option<String> {
        self.resolve_relocated_pointer(ptr, budget)
            .filter(|global| global.byte_offset == 0)
            .map(|global| global.name)
    }

    pub(in crate::midend::builder) fn relocation_name_for_pcode_op(
        &self,
        address: u64,
    ) -> Option<String> {
        // PE base-relocation and MinGW pseudo-relocation use-sites may be
        // retained with an empty value when no symbol identity is available.
        // They remain useful through `contains_key` for relocation presence,
        // but an empty marker is not a valid C identifier or global pointer
        // name and must never become `AddressOfGlobal("")`.
        if let Some(name) = self.options.relocation_names.get(&address) {
            return (!name.is_empty()).then(|| sanitize_c_identifier(name));
        }
        let max_inline_reloc_delta = u64::from(self.options.pointer_size.min(4));
        let (reloc_addr, name) = self
            .options
            .relocation_names
            .iter()
            .filter_map(|(&reloc_addr, name)| {
                if name.is_empty() {
                    return None;
                }
                let delta = reloc_addr.checked_sub(address)?;
                (delta > 0 && delta <= max_inline_reloc_delta).then_some((delta, reloc_addr, name))
            })
            .min_by_key(|(delta, reloc_addr, _)| (*delta, *reloc_addr))
            .map(|(_, reloc_addr, name)| (reloc_addr, name))?;
        // Only treat a relocation as inline to `address` when no other
        // instruction starts between `address` and `reloc_addr` (inclusive).
        // Without this bound, a short instruction (e.g. a 3-byte `mov [rdi], rsi`)
        // steals the relocation inside the immediately following `call` or `jmp`.
        if self
            .pcode
            .blocks
            .iter()
            .flat_map(|block| block.ops.iter())
            .any(|op| op.address > address && op.address <= reloc_addr)
        {
            return None;
        }
        Some(sanitize_c_identifier(name))
    }

    pub(in crate::midend::builder) fn resolve_relocated_pointer(
        &self,
        ptr: &Varnode,
        budget: usize,
    ) -> Option<ResolvedGlobalPointer> {
        if budget == 0 {
            return None;
        }
        if !ptr.is_constant
            && self.output_is_mapped_global_memory(ptr)
            && let Some(name) = self
                .options
                .indirect_global_names
                .get(&ptr.offset)
                .filter(|name| !name.is_empty())
        {
            return Some(ResolvedGlobalPointer {
                name: sanitize_c_identifier(name),
                byte_offset: 0,
                global_size: None,
            });
        }
        if ptr.is_constant
            && let Some(name) = self
                .options
                .relocation_names
                .get(&ptr.offset)
                .filter(|name| !name.is_empty())
        {
            return Some(ResolvedGlobalPointer {
                name: sanitize_c_identifier(name),
                byte_offset: 0,
                global_size: self.options.global_sizes.get(&ptr.offset).copied(),
            });
        }
        let (_, op) = self.lookup_def_site(ptr)?;
        match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
                self.resolve_relocated_pointer(op.inputs.first()?, budget - 1)
            }
            PcodeOpcode::Load => self.resolve_relocated_load_pointer(op, budget - 1),
            PcodeOpcode::IntAdd | PcodeOpcode::PtrSub => {
                let mut base = self.resolve_relocated_pointer(op.inputs.first()?, budget - 1)?;
                let delta = signed_const_displacement(op.inputs.get(1)?)?;
                base.byte_offset = base.byte_offset.checked_add(delta)?;
                Some(base)
            }
            PcodeOpcode::IntSub => {
                let mut base = self.resolve_relocated_pointer(op.inputs.first()?, budget - 1)?;
                let delta = signed_const_displacement(op.inputs.get(1)?)?;
                base.byte_offset = base.byte_offset.checked_sub(delta)?;
                Some(base)
            }
            PcodeOpcode::PtrAdd => {
                let mut base = self.resolve_relocated_pointer(op.inputs.first()?, budget - 1)?;
                let index = signed_const_displacement(op.inputs.get(1)?)?;
                let scale = const_offset(op.inputs.get(2)?)?;
                let delta = index.checked_mul(scale)?;
                base.byte_offset = base.byte_offset.checked_add(delta)?;
                Some(base)
            }
            _ => {
                let addr = self.resolve_global_address(ptr, budget)?;
                let (&base_addr, name) = self
                    .options
                    .global_names
                    .iter()
                    .filter(|(base_addr, _)| **base_addr <= addr)
                    .max_by_key(|(base_addr, _)| **base_addr)?;
                let size = self
                    .options
                    .global_sizes
                    .get(&base_addr)
                    .copied()
                    .unwrap_or(0);
                let byte_offset = addr.checked_sub(base_addr)?;
                if size != 0 && byte_offset < size {
                    Some(ResolvedGlobalPointer {
                        name: name.clone(),
                        byte_offset: i64::try_from(byte_offset).ok()?,
                        global_size: Some(size),
                    })
                } else {
                    None
                }
            }
        }
    }

    pub(in crate::midend::builder) fn resolve_relocated_load_pointer(
        &self,
        op: &PcodeOp,
        budget: usize,
    ) -> Option<ResolvedGlobalPointer> {
        if op.opcode != PcodeOpcode::Load || op.inputs.len() < 2 {
            return None;
        }
        if let Some(name) = self.relocation_name_for_pcode_op(op.address) {
            return Some(ResolvedGlobalPointer {
                name,
                byte_offset: 0,
                global_size: None,
            });
        }
        let literal_addr = self.resolve_global_address(op.inputs.get(1)?, budget)?;
        if let Some(name) = self
            .options
            .relocation_names
            .get(&literal_addr)
            .filter(|name| !name.is_empty())
        {
            return Some(ResolvedGlobalPointer {
                name: sanitize_c_identifier(name),
                byte_offset: 0,
                global_size: None,
            });
        }
        let target_addr = self.read_pointer_from_binary(literal_addr)?;
        self.options
            .global_names
            .get(&target_addr)
            .cloned()
            .map(|name| ResolvedGlobalPointer {
                name,
                byte_offset: 0,
                global_size: self.options.global_sizes.get(&target_addr).copied(),
            })
    }

    pub(in crate::midend::builder) fn read_readonly_scalar_from_binary(
        &self,
        address: u64,
        size: u32,
    ) -> Option<u64> {
        if self.options.relocation_names.contains_key(&address)
            || self.options.global_names.contains_key(&address)
        {
            return None;
        }
        self.read_scalar_from_binary(address, size, true)
    }

    /// The string literal at `address`, spelled as the name it prints as,
    /// when the bytes there are one.
    ///
    /// Strings are scanned blindly at load time, and that scan has to keep a
    /// minimum length: across twenty test binaries a data section holds 9,120
    /// null-delimited runs of three bytes or fewer, nearly all of them halves
    /// of pointers in a jump table. Below the minimum the scan cannot tell
    /// `"ol"` from `pI`.
    ///
    /// Here it can, because the question is different: this is a constant the
    /// code itself uses, so the only candidates are addresses something
    /// actually points at. `find_substring(str, "ol")` printed as
    /// `find_substring(&local_6, 5368725504)` and `printf("%d\n", x)` as
    /// `FUN_0x140002700(5368725523, x)` -- both are two- and three-byte
    /// strings the blind scan is right to skip and this is right to read.
    ///
    /// Deliberately strict: read-only storage and printable characters all the
    /// way to a NUL terminator. The address may be inside a longer literal:
    /// compilers merge strings and reuse their NUL-terminated suffixes.
    ///
    /// The same bytes can also be UTF-16. `L"path"` is `70 00 61 00 ...`, and
    /// read a byte at a time it stops after one character: the call printed
    /// as `GetEnvironmentVariableW("p")`. A byte string of two or more
    /// characters cannot also be UTF-16 text (its first code unit would have
    /// a printable high byte, which no accepted unit has), so the UTF-16
    /// reading is only consulted when the byte reading is one character or
    /// none. It is taken when it is a whole UTF-16 string of at least two
    /// code units from the printable set the `strings` extractor reports wide
    /// text with, ended by a zero code unit (see `read_utf16le_string` for
    /// what counts as whole). A lone `70 00 00 00` stays `"p"`:
    /// the bytes cannot say which it is -- see
    /// [`Self::read_string_literal_with_width`] for when a prototype can.
    pub(in crate::midend::builder) fn read_string_literal_from_binary(
        &self,
        address: u64,
    ) -> Option<String> {
        let readings = self.string_literal_readings(address)?;
        let narrow = readings.narrow.as_ref();
        if narrow.is_some_and(|text| text.len() >= 2) {
            return narrow.map(|text| narrow_string_literal(text));
        }
        // From the bytes alone, only where `wchar_t` is 16 bits (the Windows
        // ABI), which is where UTF-16 strings are everyday data. Elsewhere a
        // run of one-character byte strings (`"A" "B"` is `41 00 42 00 00`)
        // is the likelier reading of the same bytes, and only a prototype is
        // evidence for UTF-16.
        if let Some((text, prefix)) = &readings.utf16
            && *prefix == Utf16LiteralPrefix::WideChar
            && text.chars().count() >= MIN_UTF16_UNITS_FROM_BYTES
        {
            return Some(utf16_string_literal(text, *prefix));
        }
        narrow.map(|text| narrow_string_literal(text))
    }

    /// The string literal at `address` read with characters of `width`, when
    /// the bytes there are one: what a callee whose prototype reads that
    /// width sees. Unlike [`Self::read_string_literal_from_binary`] a single
    /// UTF-16 character is accepted, since the evidence for the width comes
    /// from the prototype rather than from the bytes.
    pub(in crate::midend::builder) fn read_string_literal_with_width(
        &self,
        address: u64,
        width: StringLiteralWidth,
    ) -> Option<String> {
        let readings = self.string_literal_readings(address)?;
        match width {
            StringLiteralWidth::Narrow => readings.narrow.map(|text| narrow_string_literal(&text)),
            StringLiteralWidth::Utf16 => readings
                .utf16
                .map(|(text, prefix)| utf16_string_literal(&text, prefix)),
        }
    }

    /// Every literal this function read whose bytes are also a string of the
    /// other width, mapped to that other spelling: `";"` -> `L";"` for
    /// `3b 00 00 00`, and `L"AB"` -> `"A"` for `41 00 42 00 00 00`. Only
    /// literals read from a single address: a text read from two no longer
    /// names one set of bytes. Normalize re-spells one where a prototype
    /// reads the argument with the other width.
    pub(in crate::midend) fn string_literal_alternates(
        &self,
    ) -> std::collections::HashMap<String, String> {
        self.string_literal_addresses
            .iter()
            .filter_map(|(name, address)| {
                let other = match string_literal_width(name)? {
                    StringLiteralWidth::Narrow => StringLiteralWidth::Utf16,
                    StringLiteralWidth::Utf16 => StringLiteralWidth::Narrow,
                };
                let alternate = self.read_string_literal_with_width((*address)?, other)?;
                Some((name.clone(), alternate))
            })
            .collect()
    }

    /// Both readings of the bytes at `address`: as a byte string and as
    /// UTF-16LE (one code unit or more).
    fn string_literal_readings(&self, address: u64) -> Option<StringLiteralReadings> {
        const MAX_INLINE_STRING_LEN: usize = 512;
        let binary = self.binary?;
        let inner = binary.inner();
        let section = inner.sections.iter().find(|section| {
            let start = section.virtual_address;
            start
                .checked_add(section.file_size.min(section.virtual_size))
                .is_some_and(|end| (start..end).contains(&address))
        })?;
        // Allocated and read-only. Testing only "not writable, not executable"
        // admits a section with no permissions at all, and an ELF's
        // `.shstrtab`/`.strtab`/`.comment` are exactly that -- never mapped,
        // and every one of them reports a virtual address of zero. Any small
        // integer therefore "lands" in whichever comes first: the constant 11
        // (SIGSEGV, to `raise`) read back as `".interp"`, which is the section
        // name sitting at offset 11 of the section-name table.
        if !section.is_readable
            || section.is_writable
            || section.is_executable
            || is_non_data_metadata_section(&section.name)
        {
            return None;
        }
        let offset_in_section = address.checked_sub(section.virtual_address)?;
        let file_offset = section.file_offset.checked_add(offset_in_section)? as usize;
        let section_end = (section.file_offset + section.file_size) as usize;
        let data = inner.data.as_slice();
        let bytes = data.get(..section_end.min(data.len()))?;
        let narrow = read_narrow_string(bytes, file_offset, MAX_INLINE_STRING_LEN);
        // A UTF-16 string is an array of 16-bit units, aligned to 2 like any
        // `wchar_t` / `char16_t` array; an odd address is a byte string's.
        let utf16 = (binary.is_little_endian() && address % 2 == 0)
            .then(|| read_utf16le_string(bytes, file_offset, MAX_INLINE_STRING_LEN))
            .flatten()
            .map(|text| {
                // `wchar_t` is 16 bits only under the Windows ABI.
                let prefix = if inner.format.starts_with("PE") || inner.format.contains("COFF") {
                    Utf16LiteralPrefix::WideChar
                } else {
                    Utf16LiteralPrefix::Char16
                };
                (text, prefix)
            });
        Some(StringLiteralReadings { narrow, utf16 })
    }

    fn read_pointer_from_binary(&self, address: u64) -> Option<u64> {
        self.read_scalar_from_binary(address, self.options.pointer_size, false)
    }

    fn read_scalar_from_binary(
        &self,
        address: u64,
        size: u32,
        require_readonly: bool,
    ) -> Option<u64> {
        let binary = self.binary?;
        let size = size as usize;
        let section = binary.inner().sections.iter().find(|section| {
            let start = section.virtual_address;
            start
                .checked_add(section.file_size.min(section.virtual_size))
                .is_some_and(|end| (start..end).contains(&address))
        })?;
        // Same exposure as `read_string_literal_from_binary`: an unmapped section
        // reports virtual address zero, so a small constant resolves into it.
        if !section.is_readable {
            return None;
        }
        if require_readonly && section.is_writable {
            return None;
        }
        let offset_in_section = address.checked_sub(section.virtual_address)?;
        let file_offset = section.file_offset.checked_add(offset_in_section)? as usize;
        let bytes = binary.inner().data.as_slice();
        let raw = bytes.get(file_offset..file_offset.checked_add(size)?)?;
        let is_big_endian = !binary.is_little_endian();
        match size {
            1 => raw.first().copied().map(u64::from),
            2 => {
                let arr: [u8; 2] = raw.try_into().ok()?;
                Some(if is_big_endian {
                    u16::from_be_bytes(arr)
                } else {
                    u16::from_le_bytes(arr)
                } as u64)
            }
            4 => {
                let arr: [u8; 4] = raw.try_into().ok()?;
                Some(if is_big_endian {
                    u32::from_be_bytes(arr)
                } else {
                    u32::from_le_bytes(arr)
                } as u64)
            }
            8 => {
                let arr: [u8; 8] = raw.try_into().ok()?;
                Some(if is_big_endian {
                    u64::from_be_bytes(arr)
                } else {
                    u64::from_le_bytes(arr)
                })
            }
            _ => None,
        }
    }

    pub(in crate::midend::builder) fn resolve_global_address(
        &self,
        ptr: &Varnode,
        budget: usize,
    ) -> Option<u64> {
        self.resolve_global_address_at(ptr, budget, self.current_lowering_site)
    }

    /// Resolve definitions at their use sites so an in-place register update
    /// reads the prior value instead of recursively selecting itself.
    fn resolve_global_address_at(
        &self,
        ptr: &Varnode,
        budget: usize,
        use_site: Option<LoweringSite>,
    ) -> Option<u64> {
        if ptr.is_constant {
            return if ptr.offset != 0 {
                Some(ptr.offset)
            } else if ptr.constant_val >= 0 {
                Some(ptr.constant_val as u64)
            } else {
                None
            };
        }
        if budget == 0 {
            return None;
        }
        let (site, op) = self.lookup_def_site_at(ptr, use_site)?;
        let input_use_site = Some(site);
        match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
                self.resolve_global_address_at(op.inputs.first()?, budget - 1, input_use_site)
            }
            PcodeOpcode::IntAdd | PcodeOpcode::PtrSub => {
                let base =
                    self.resolve_global_address_at(op.inputs.first()?, budget - 1, input_use_site)?;
                let delta = signed_const_displacement(op.inputs.get(1)?)?;
                if delta >= 0 {
                    base.checked_add(delta as u64)
                } else {
                    base.checked_sub(delta.unsigned_abs())
                }
            }
            PcodeOpcode::IntSub => {
                let base =
                    self.resolve_global_address_at(op.inputs.first()?, budget - 1, input_use_site)?;
                let delta = signed_const_displacement(op.inputs.get(1)?)?;
                if delta >= 0 {
                    base.checked_sub(delta as u64)
                } else {
                    base.checked_add(delta.unsigned_abs())
                }
            }
            PcodeOpcode::IntOr => {
                let lhs =
                    self.resolve_global_address_at(op.inputs.first()?, budget - 1, input_use_site)?;
                let rhs =
                    self.resolve_global_address_at(op.inputs.get(1)?, budget - 1, input_use_site)?;
                Some(lhs | rhs)
            }
            PcodeOpcode::IntAnd => {
                let lhs =
                    self.resolve_global_address_at(op.inputs.first()?, budget - 1, input_use_site)?;
                let rhs =
                    self.resolve_global_address_at(op.inputs.get(1)?, budget - 1, input_use_site)?;
                Some(lhs & rhs)
            }
            PcodeOpcode::IntXor => {
                let lhs =
                    self.resolve_global_address_at(op.inputs.first()?, budget - 1, input_use_site)?;
                let rhs =
                    self.resolve_global_address_at(op.inputs.get(1)?, budget - 1, input_use_site)?;
                Some(lhs ^ rhs)
            }
            PcodeOpcode::IntLeft => {
                let value =
                    self.resolve_global_address_at(op.inputs.first()?, budget - 1, input_use_site)?;
                let shift = const_offset(op.inputs.get(1)?)?;
                u32::try_from(shift)
                    .ok()
                    .map(|shift| value.checked_shl(shift).unwrap_or(0))
            }
            PcodeOpcode::IntRight => {
                let value =
                    self.resolve_global_address_at(op.inputs.first()?, budget - 1, input_use_site)?;
                let shift = const_offset(op.inputs.get(1)?)?;
                u32::try_from(shift)
                    .ok()
                    .map(|shift| value.checked_shr(shift).unwrap_or(0))
            }
            PcodeOpcode::PtrAdd => {
                let base =
                    self.resolve_global_address_at(op.inputs.first()?, budget - 1, input_use_site)?;
                let index = signed_const_displacement(op.inputs.get(1)?)?;
                let scale = const_offset(op.inputs.get(2)?)?;
                let delta = index.checked_mul(scale)?;
                if delta >= 0 {
                    base.checked_add(delta as u64)
                } else {
                    base.checked_sub(delta.unsigned_abs())
                }
            }
            _ => None,
        }
    }
}

/// The NUL-terminated byte string starting at `start`: printable ASCII (and
/// tab/newline/return) up to a terminator within `max_len` bytes. `start` may
/// point into a longer literal when the suffix is independently NUL-terminated.
fn read_narrow_string(bytes: &[u8], start: usize, max_len: usize) -> Option<String> {
    let limit = bytes.len().min(start.saturating_add(max_len));
    let mut end = start;
    while end < limit {
        match bytes[end] {
            0 => break,
            byte if matches!(byte, 0x09 | 0x0a | 0x0d) || (0x20..0x7f).contains(&byte) => end += 1,
            _ => return None,
        }
    }
    if end == start || bytes.get(end) != Some(&0) {
        return None;
    }
    std::str::from_utf8(&bytes[start..end])
        .ok()
        .map(str::to_string)
}

/// Code units a UTF-16 reading needs before the bytes alone make it the
/// literal: the `strings` extractor's minimum for wide text.
const MIN_UTF16_UNITS_FROM_BYTES: usize = 2;

/// The two ways the bytes at one address can be a string.
struct StringLiteralReadings {
    narrow: Option<String>,
    utf16: Option<(String, Utf16LiteralPrefix)>,
}

/// A UTF-16 code unit of text: printable ASCII, Latin-1 or Latin Extended-A,
/// the set the `strings` extractor accepts for wide text
/// (`fission_static::analysis::strings`). Every such unit has a high byte of
/// 0 or 1, so a pair of printable ASCII bytes is never one.
fn is_utf16_text_unit(unit: u16) -> bool {
    matches!(unit, 0x09 | 0x0a | 0x0d | 0x20..=0x7e | 0xa0..=0x17f)
}

/// The UTF-16LE string starting at `start`: text code units
/// ([`is_utf16_text_unit`]) ended by a zero code unit within `max_units`.
/// At least one unit must be ASCII. One unit is enough here; how many make
/// the bytes alone sufficient evidence is the caller's
/// [`MIN_UTF16_UNITS_FROM_BYTES`].
///
/// It must also be a whole string, not the tail of a longer one, and the
/// byte before it has to be zero either way. A string after a UTF-16 one
/// follows its zero code unit. One after a byte string follows that string's
/// NUL with no padding, so the code unit straddling the boundary is text
/// (`... 'W' 00 | 'U' 00 'S' 00 ...`, `L"USER32.DLL"` right after
/// `"...ExW"`). The two differ further back: a tail of `L"xpath"` reaches the
/// zero unit before `x` through text units only, while the units before a
/// byte string's last character pair printable ASCII bytes, which are never
/// text units.
fn read_utf16le_string(bytes: &[u8], start: usize, max_units: usize) -> Option<String> {
    const MIN_UNITS: usize = 1;
    let unit_at = |offset: usize| -> Option<u16> {
        let pair = bytes.get(offset..offset.checked_add(2)?)?;
        Some(u16::from_le_bytes([pair[0], pair[1]]))
    };
    if bytes.get(start.checked_sub(1)?) != Some(&0) {
        return None;
    }
    let mut cursor = start;
    for walked in 0..=max_units {
        let Some(unit) = cursor.checked_sub(2).and_then(unit_at) else {
            break;
        };
        if unit == 0 {
            if walked == 0 {
                break;
            }
            return None;
        }
        if !is_utf16_text_unit(unit) {
            break;
        }
        cursor -= 2;
    }
    let mut units = Vec::new();
    loop {
        let unit = unit_at(start + 2 * units.len())?;
        if unit == 0 {
            break;
        }
        if units.len() == max_units || !is_utf16_text_unit(unit) {
            return None;
        }
        units.push(unit);
    }
    // Text has an ASCII character somewhere. A run of only Latin-1 and
    // Latin Extended-A units is what byte data reads as -- `01 01 01 01` is
    // `U+0101 U+0101` -- and a table of small integers became
    // `L"\u{101}\u{101}\u{101}\u{101}\u{101}"` without this.
    if units.len() < MIN_UNITS || !units.iter().any(|&unit| unit < 0x80) {
        return None;
    }
    String::from_utf16(&units).ok()
}

/// Reject read-only allocated ELF/linker metadata sections (`.interp`,
/// `.dynstr`, `.note.*`, `.rela.*`, `.eh_frame*`, etc.) so small struct or
/// array offsets in PIE binaries are not mistaken for string literals.
fn is_non_data_metadata_section(name: &str) -> bool {
    let name = name.trim();
    matches!(
        name,
        ".interp"
            | ".dynsym"
            | ".dynstr"
            | ".symtab"
            | ".strtab"
            | ".shstrtab"
            | ".comment"
            | ".eh_frame"
            | ".eh_frame_hdr"
            | ".gcc_except_table"
            | ".gnu.hash"
            | ".gnu.version"
            | ".gnu.version_r"
            | ".gnu.version_d"
            | ".hash"
    ) || name.starts_with(".note.")
        || name.starts_with(".rela.")
        || name.starts_with(".rel.")
        || name.starts_with(".gnu.")
}

#[cfg(test)]
mod string_literal_tests {
    use super::is_non_data_metadata_section;

    #[test]
    fn metadata_sections_are_rejected_while_data_sections_stay_eligible() {
        for name in [
            ".interp",
            ".dynstr",
            ".dynsym",
            ".strtab",
            ".shstrtab",
            ".comment",
            ".eh_frame",
            ".eh_frame_hdr",
            ".note.ABI-tag",
            ".note.gnu.property",
            ".rela.dyn",
            ".rel.plt",
            ".gnu.hash",
            ".gnu.version",
        ] {
            assert!(
                is_non_data_metadata_section(name),
                "expected reject: {name}"
            );
        }
        for name in [".rodata", ".rodata.str1.1", ".rdata", "__cstring", ".data"] {
            assert!(
                !is_non_data_metadata_section(name),
                "expected allow: {name}"
            );
        }
    }
}
