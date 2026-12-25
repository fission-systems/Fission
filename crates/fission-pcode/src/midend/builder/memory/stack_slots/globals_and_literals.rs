use super::*;

/// The longest instruction a relocation site is looked for in. It bounds an
/// extent the p-code cannot, when an instruction lifts to no p-code or the
/// function has a gap.
const MAX_RELOCATED_INSTRUCTION_BYTES: u64 = 16;

/// An address the linker fixed: a constant, or a constant offset from a
/// thread or segment base.
#[derive(Debug, Clone, Copy)]
struct LinkTimeAddress {
    thread_relative: bool,
    value: u64,
}

/// What the relocation inside a memory instruction says about its access.
struct RelocatedAccess {
    name: String,
    /// Where in the symbol the access reads or writes, when it accesses the
    /// symbol itself; `None` when it goes through a slot holding the symbol's
    /// address (a GOT or literal-pool entry).
    place: Option<SymbolPlace>,
}

/// A byte offset into a symbol, and the symbol's size when it has one.
#[derive(Debug, Clone, Copy)]
struct SymbolPlace {
    offset: i64,
    size: Option<u64>,
}

impl<'a> PreviewBuilder<'a> {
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

    /// The symbol `name` accessed at `place`: the object itself when the
    /// access covers it, else a typed dereference of its address.
    fn symbol_lvalue(&self, name: String, place: SymbolPlace, ty: NirType) -> PreHirLValue {
        if place.offset == 0 {
            return self.global_lvalue_at_zero_offset(name, place.size, ty);
        }
        PreHirLValue::Deref {
            ptr: Box::new(PreHirExpr::PtrOffset {
                base: Box::new(PreHirExpr::AddressOfGlobal(name)),
                offset: place.offset,
            }),
            ty,
        }
    }

    pub(in crate::midend::builder) fn try_global_memory_lvalue(
        &self,
        op: &PcodeOp,
        ptr: &Varnode,
        ty: NirType,
    ) -> Option<PreHirLValue> {
        if let Some(access) = self.relocation_for_access(op, ptr, self.current_lowering_site) {
            if let Some(place) = access.place {
                return Some(self.symbol_lvalue(access.name, place, ty));
            }
            let global_size = self
                .resolve_global_address(ptr, 16)
                .and_then(|addr| self.options.global_sizes.get(&addr).copied());
            return Some(self.global_lvalue_at_zero_offset(access.name, global_size, ty));
        }
        if let Some(global) = self.resolve_relocated_pointer(ptr, 16) {
            let place = SymbolPlace {
                offset: global.byte_offset,
                size: global.global_size,
            };
            return Some(self.symbol_lvalue(global.name, place, ty));
        }
        let addr = self.resolve_global_address(ptr, 16)?;
        let global_size = self.options.global_sizes.get(&addr).copied();
        self.options
            .global_names
            .get(&addr)
            .cloned()
            .map(|name| self.global_lvalue_at_zero_offset(name, global_size, ty))
    }

    /// What a `Load` that reads a relocated symbol itself yields: the value at
    /// that place in it (`return ext_g;`), not the symbol's address. It stays
    /// a memory read, so a later store to the symbol does not move past it.
    pub(in crate::midend::builder) fn relocated_symbol_read(
        &self,
        op: &PcodeOp,
        ty: NirType,
    ) -> Option<PreHirExpr> {
        let access =
            self.relocation_for_access(op, op.inputs.get(1)?, self.current_lowering_site)?;
        let offset = access.place?.offset;
        let mut ptr = PreHirExpr::AddressOfGlobal(access.name);
        if offset != 0 {
            ptr = PreHirExpr::PtrOffset {
                base: Box::new(ptr),
                offset,
            };
        }
        Some(PreHirExpr::Load {
            ptr: Box::new(ptr),
            ty,
        })
    }

    /// The symbol a relocation names as the location the `Load` or `Store`
    /// `op` accesses through `ptr`, read at `use_site`.
    ///
    /// A relocation patches bytes of one instruction and describes one
    /// link-time operand, so it names the access only when its site lies
    /// inside `op`'s instruction and the accessed address is fixed at link
    /// time. Object files and `--emit-relocs` images keep a relocation for
    /// every such operand: the next instruction's (`str x0, [x1]; bl sink`)
    /// or another operand of this one (`tbl(,%rax,8)`) would otherwise
    /// replace the pointer with the symbol.
    fn relocation_for_access(
        &self,
        op: &PcodeOp,
        ptr: &Varnode,
        use_site: Option<LoweringSite>,
    ) -> Option<RelocatedAccess> {
        // The address of an unapplied field is built where it is added.
        if self.has_unapplied_operand(op.address) {
            return None;
        }
        if let Some((name, offset)) = self.thread_access(op.address) {
            let size = None;
            return Some(RelocatedAccess {
                name,
                place: Some(SymbolPlace { offset, size }),
            });
        }
        if let Some(symbol) = self.got_slot_symbol(op, ptr, use_site) {
            return Some(RelocatedAccess {
                name: sanitize_c_identifier(symbol),
                place: None,
            });
        }
        let address = self.link_time_address(ptr, 16, use_site)?;
        // The relocation that holds this address says which symbol it is, also
        // where the address lies outside it (`arr[i - 1]`, a slot spacing).
        if !address.thread_relative
            && let Some((name, offset)) =
                self.symbol_for_constant(op.address, address.value, ptr.size)
            && !self.is_slot_or_code(address.value)
        {
            if !self.has_declared_address(&name) {
                return None;
            }
            let size = self.symbol_size(address.value.wrapping_sub(offset as u64));
            return Some(RelocatedAccess {
                name,
                place: Some(SymbolPlace { offset, size }),
            });
        }
        let name = sanitize_c_identifier(self.relocation_in_instruction(op.address)?);
        // Without a declared address (a TLS symbol, an undefined
        // `STT_OBJECT`) the name is not storage presentation declares, so a
        // store to it would be dropped as a write to an unread local. Keep the
        // address instead.
        if !self.has_declared_address(&name) {
            return None;
        }
        let mut place = self.place_in_symbol(&name, address.value);
        if address.thread_relative {
            // A slot is never addressed from a thread or segment base. The
            // offset of an unapplied relocation is not in the bytes.
            place = place.or(Some(SymbolPlace {
                offset: 0,
                size: None,
            }));
        }
        Some(RelocatedAccess { name, place })
    }

    /// Whether the output declares storage for `name`.
    pub(super) fn has_declared_address(&self, name: &str) -> bool {
        !self.global_name_addresses(name).is_empty()
    }

    /// The addresses of the global symbols spelled `name`.
    fn global_name_addresses(&self, name: &str) -> &[u64] {
        self.global_name_index
            .get_or_init(|| {
                fission_midend_core::ir::GlobalNameIndex::of(&self.options.global_names)
            })
            .addresses(name)
    }

    /// Whether `address` is an import slot or lies in code.
    fn is_slot_or_code(&self, address: u64) -> bool {
        self.binary.is_some_and(|binary| {
            let binary = binary.inner();
            binary.iat_symbols.contains_key(&address)
                || binary.sections.iter().any(|section| {
                    section.is_executable
                        && address
                            .checked_sub(section.virtual_address)
                            .is_some_and(|offset| offset < section.virtual_size)
                })
        })
    }

    /// The size of the symbol at `start`, when it has one.
    fn symbol_size(&self, start: u64) -> Option<u64> {
        self.options
            .global_sizes
            .get(&start)
            .copied()
            .filter(|&size| size > 0)
    }

    /// Where `address` lies in the symbol `name`, when that location is part
    /// of the symbol. An import slot is named after the symbol but holds its
    /// address. Code is never read or written as data, so an address in an
    /// executable section is a slot or an unrelocated `adrp` page, not the
    /// symbol.
    fn place_in_symbol(&self, name: &str, address: u64) -> Option<SymbolPlace> {
        if self.is_slot_or_code(address) {
            return None;
        }
        let starts = self.global_name_addresses(name);
        let &start = starts[..starts.partition_point(|&start| start <= address)].last()?;
        let offset = address - start;
        let size = self.symbol_size(start);
        // A defined symbol must contain the address. An undefined one lives
        // outside every mapped section and has no size, so any offset from it
        // that stays outside them is its own.
        let inside = offset == 0
            || match size {
                Some(size) => offset < size,
                None => {
                    !self.options.is_mapped_global(start) && !self.options.is_mapped_global(address)
                }
            };
        if !inside {
            return None;
        }
        Some(SymbolPlace {
            offset: i64::try_from(offset).ok()?,
            size,
        })
    }

    /// The first named relocation inside the instruction at `address`.
    ///
    /// A use-site kept with an empty name (a PE base relocation, a MinGW
    /// pseudo-relocation) marks presence only: it is not a C identifier and
    /// must never become `AddressOfGlobal("")`.
    pub(in crate::midend::builder) fn relocation_in_instruction(
        &self,
        address: u64,
    ) -> Option<&str> {
        if self.options.relocation_names.is_empty() {
            return None;
        }
        (address..self.instruction_extent_end(address))
            .find_map(|site| self.relocation_symbol(site))
    }

    /// One past the last byte of the instruction at `address`. P-code ops
    /// carry no length, so the next instruction address the function's p-code
    /// names bounds it. The function's last instruction has no such bound and
    /// gets a short field past its opcode.
    pub(super) fn instruction_extent_end(&self, address: u64) -> u64 {
        let starts = self.instruction_starts.get_or_init(|| {
            let mut starts: Vec<u64> = self
                .pcode
                .blocks
                .iter()
                .flat_map(|block| &block.ops)
                .map(|op| op.address)
                .collect();
            starts.sort_unstable();
            starts.dedup();
            starts
        });
        match starts.get(starts.partition_point(|&start| start <= address)) {
            Some(&next) => next.min(address.saturating_add(MAX_RELOCATED_INSTRUCTION_BYTES)),
            None => address.saturating_add(u64::from(self.options.pointer_size.min(4)) + 1),
        }
    }

    /// `ptr` as an address the linker fixed, when it is one: built from
    /// constants alone, or a constant offset from a thread or segment base
    /// (`%gs:` per-CPU, TLS). A relocation says nothing about an address that
    /// depends on a general register at run time.
    ///
    /// Unlike [`Self::resolve_global_address`] this takes either operand of an
    /// addition as a computed constant: a RISC-V `%lo` field is added as a
    /// temporary that holds the constant.
    fn link_time_address(
        &self,
        ptr: &Varnode,
        budget: usize,
        use_site: Option<LoweringSite>,
    ) -> Option<LinkTimeAddress> {
        let absolute = |value| LinkTimeAddress {
            thread_relative: false,
            value,
        };
        if ptr.is_constant {
            return Some(absolute(ptr.offset));
        }
        if self.register_namer().is_thread_or_segment_base(ptr) {
            return Some(LinkTimeAddress {
                thread_relative: true,
                value: 0,
            });
        }
        if budget == 0 {
            return None;
        }
        let (site, op) = self.lookup_def_site_at(ptr, use_site)?;
        let input =
            |index: usize| self.link_time_address(op.inputs.get(index)?, budget - 1, Some(site));
        // Arithmetic other than adding to it does not keep a base.
        let constant = |index: usize| input(index).filter(|address| !address.thread_relative);
        let combine = |lhs: LinkTimeAddress, rhs: LinkTimeAddress, value: u64| {
            (!(lhs.thread_relative && rhs.thread_relative)).then(|| LinkTimeAddress {
                thread_relative: lhs.thread_relative || rhs.thread_relative,
                value,
            })
        };
        let resolved = match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt => input(0)?,
            PcodeOpcode::IntSExt => {
                let source = input(0)?;
                let bits = op.inputs.first()?.size.checked_mul(8)?;
                let value = if (1..64).contains(&bits) {
                    let shift = 64 - bits;
                    (((source.value << shift) as i64) >> shift) as u64
                } else {
                    source.value
                };
                LinkTimeAddress { value, ..source }
            }
            PcodeOpcode::IntAdd | PcodeOpcode::PtrSub => {
                let (lhs, rhs) = (input(0)?, input(1)?);
                combine(lhs, rhs, lhs.value.wrapping_add(rhs.value))?
            }
            PcodeOpcode::IntSub => {
                let (lhs, rhs) = (input(0)?, constant(1)?);
                combine(lhs, rhs, lhs.value.wrapping_sub(rhs.value))?
            }
            PcodeOpcode::PtrAdd => {
                let base = input(0)?;
                let delta = constant(1)?.value.wrapping_mul(constant(2)?.value);
                LinkTimeAddress {
                    value: base.value.wrapping_add(delta),
                    ..base
                }
            }
            PcodeOpcode::IntMult => absolute(constant(0)?.value.wrapping_mul(constant(1)?.value)),
            PcodeOpcode::IntOr => absolute(constant(0)?.value | constant(1)?.value),
            PcodeOpcode::IntAnd => absolute(constant(0)?.value & constant(1)?.value),
            PcodeOpcode::IntXor => absolute(constant(0)?.value ^ constant(1)?.value),
            PcodeOpcode::IntLeft => {
                let shift = u32::try_from(constant(1)?.value).ok()?;
                absolute(constant(0)?.value.checked_shl(shift).unwrap_or(0))
            }
            PcodeOpcode::IntRight => {
                let shift = u32::try_from(constant(1)?.value).ok()?;
                absolute(constant(0)?.value.checked_shr(shift).unwrap_or(0))
            }
            _ => return None,
        };
        let bits = op.output.as_ref()?.size.checked_mul(8)?;
        let value = if (1..64).contains(&bits) {
            resolved.value & ((1_u64 << bits) - 1)
        } else {
            resolved.value
        };
        Some(LinkTimeAddress { value, ..resolved })
    }

    pub(super) fn resolve_relocated_pointer(
        &self,
        ptr: &Varnode,
        budget: usize,
    ) -> Option<ResolvedGlobalPointer> {
        self.resolve_relocated_pointer_at(ptr, budget, self.current_lowering_site)
    }

    /// Definitions are read at their use sites: a temporary that each GOT slot
    /// load reuses (i386 PIC) holds the slot of the load before the use, not
    /// of the last one.
    fn resolve_relocated_pointer_at(
        &self,
        ptr: &Varnode,
        budget: usize,
        use_site: Option<LoweringSite>,
    ) -> Option<ResolvedGlobalPointer> {
        if budget == 0 {
            return None;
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
        let (site, op) = self.lookup_def_site_at(ptr, use_site)?;
        let input = |index: usize| {
            self.resolve_relocated_pointer_at(op.inputs.get(index)?, budget - 1, Some(site))
        };
        match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
                input(0)
            }
            PcodeOpcode::Load => self.resolve_relocated_load_pointer(op, budget - 1, Some(site)),
            PcodeOpcode::IntAdd | PcodeOpcode::PtrSub => {
                let mut base = input(0)?;
                let delta = signed_const_displacement(op.inputs.get(1)?)?;
                base.byte_offset = base.byte_offset.checked_add(delta)?;
                Some(base)
            }
            PcodeOpcode::IntSub => {
                let mut base = input(0)?;
                let delta = signed_const_displacement(op.inputs.get(1)?)?;
                base.byte_offset = base.byte_offset.checked_sub(delta)?;
                Some(base)
            }
            PcodeOpcode::PtrAdd => {
                let mut base = input(0)?;
                let index = signed_const_displacement(op.inputs.get(1)?)?;
                let scale = const_offset(op.inputs.get(2)?)?;
                let delta = index.checked_mul(scale)?;
                base.byte_offset = base.byte_offset.checked_add(delta)?;
                Some(base)
            }
            _ => {
                let addr = self.resolve_global_address_at(ptr, budget, use_site)?;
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
        use_site: Option<LoweringSite>,
    ) -> Option<ResolvedGlobalPointer> {
        if op.opcode != PcodeOpcode::Load || op.inputs.len() < 2 {
            return None;
        }
        if let Some(access) = self.relocation_for_access(op, &op.inputs[1], use_site) {
            // Reading the symbol itself yields its value, not its address
            // (`relocated_symbol_read`).
            if access.place.is_some() {
                return None;
            }
            return Some(ResolvedGlobalPointer {
                name: access.name,
                byte_offset: 0,
                global_size: None,
            });
        }
        let literal_addr = self.resolve_global_address_at(op.inputs.get(1)?, budget, use_site)?;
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
        if !section.is_readable || section.is_writable || section.is_executable {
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
