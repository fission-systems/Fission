use super::*;

impl<'a> PreviewBuilder<'a> {
    /// Resolves a pointer to a byte offset from the x86 `FS_OFFSET`/
    /// `GS_OFFSET` pseudo-register -- the Windows Thread Environment
    /// Block (TEB) segment base (`fs:` on 32-bit, `gs:` on 64-bit) --
    /// when it's computed as `(FS_OFFSET|GS_OFFSET) + K` for a compile-
    /// time-constant `K`, mirroring `resolve_stack_address_inner`'s own
    /// recursive `Copy`/`Cast`/`IntZExt`/`IntSExt`/`IntAdd`/`PtrAdd`
    /// structure. The register model selects the Windows ABI's exact
    /// segment base, and the target must support that storage contract.
    pub(in crate::midend::builder) fn resolve_teb_field_offset(
        &self,
        ptr: &Varnode,
    ) -> Option<i64> {
        if self.options.target_profile().format_family != FormatFamily::Pe {
            return None;
        }
        self.resolve_teb_field_offset_inner(ptr, &mut HashSet::default())
    }

    /// [`resolve_teb_field_offset`] plus [`teb_field_name`]'s lookup, for
    /// the direct "does this pointer resolve to a *known, named* TEB
    /// field" query the `Load`-lowering path needs. Returns the name
    /// wrapped in a `Cast` to the field's real type -- a bare, type-less
    /// `PreHirExpr::Var` (matching the untyped `DAT_XXXXXXXX` convention)
    /// left downstream return-type inference with nothing to work with
    /// (`undefined is_debugged(void)` on a real fixture); registering a
    /// full `self.temps`/`self.locals` binding instead (mirroring how a
    /// stack slot's `Var` is backed by one) was tried and rejected -- it
    /// makes the renderer treat the name as a genuine local needing a
    /// declaration + initializer, which it isn't (there's no assigning
    /// `PreHirStmt` for it anywhere in the body, since it's a read from a
    /// fixed location, not a computed value), producing a *worse*,
    /// uninitialized-looking declaration. A `Cast` gives the use site a
    /// real type without implying local storage that needs to exist.
    pub(in crate::midend::builder) fn try_teb_field_var(
        &self,
        ptr: &Varnode,
    ) -> Option<PreHirExpr> {
        let offset = self.resolve_teb_field_offset(ptr)?;
        let (name, is_pointer) = teb_field_name(offset, self.options.is_64bit)?;
        let ty = if is_pointer {
            type_from_size(self.options.pointer_size, false)
        } else {
            type_from_size(4, false)
        };
        Some(PreHirExpr::Cast {
            ty,
            expr: Box::new(PreHirExpr::Var(name.to_string())),
        })
    }

    fn resolve_teb_field_offset_inner(
        &self,
        ptr: &Varnode,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Option<i64> {
        if self.register_namer().is_windows_teb_base(ptr) {
            return Some(0);
        }

        let key = VarnodeKey::from(ptr);
        if !visiting.insert(key.clone()) {
            return None;
        }
        let resolved = match self.lookup_def_site(ptr).map(|(_, op)| op) {
            Some(op) => match op.opcode {
                PcodeOpcode::Copy
                | PcodeOpcode::Cast
                | PcodeOpcode::IntZExt
                | PcodeOpcode::IntSExt => {
                    self.resolve_teb_field_offset_inner(&op.inputs[0], visiting)
                }
                PcodeOpcode::IntAdd | PcodeOpcode::PtrAdd => {
                    if op.inputs.len() < 2 {
                        None
                    } else if let Some(offset) =
                        self.resolve_teb_field_offset_inner(&op.inputs[0], visiting)
                    {
                        self.resolve_constant_operand(&op.inputs[1])
                            .map(|delta| offset + delta)
                    } else if let Some(offset) =
                        self.resolve_teb_field_offset_inner(&op.inputs[1], visiting)
                    {
                        self.resolve_constant_operand(&op.inputs[0])
                            .map(|delta| offset + delta)
                    } else {
                        None
                    }
                }
                _ => None,
            },
            None => None,
        };
        visiting.remove(&key);
        resolved
    }

    /// Second hop past [`resolve_teb_field_offset`]/[`try_teb_field_var`]:
    /// the classic anti-debug check doesn't stop at
    /// `TEB.ProcessEnvironmentBlock` -- it dereferences that pointer and
    /// reads `PEB.BeingDebugged` two bytes in. Recognizes a pointer built
    /// as `Load(teb_ProcessEnvironmentBlock_address) + K` for a compile-
    /// time-constant `K`, i.e. the *value* loaded from the TEB field
    /// (not its address) used as a base for further arithmetic. Reuses
    /// [`resolve_teb_field_offset_inner`] to identify the inner `Load`'s
    /// address as specifically the `ProcessEnvironmentBlock` field
    /// (rather than some other pointer-typed TEB field) so this doesn't
    /// misfire on arithmetic over `teb_StackBase`/`teb_Self`/etc, which
    /// have no well-known fields of their own worth naming here.
    pub(in crate::midend::builder) fn resolve_peb_field_offset(
        &self,
        ptr: &Varnode,
    ) -> Option<i64> {
        if self.options.target_profile().format_family != FormatFamily::Pe {
            return None;
        }
        self.resolve_peb_field_offset_inner(ptr, &mut HashSet::default())
    }

    /// [`resolve_peb_field_offset`] plus [`peb_field_name`]'s lookup,
    /// mirroring [`try_teb_field_var`]'s `Cast`-wrapping approach (same
    /// rationale: a real type at the use site without implying a local
    /// declaration that doesn't exist).
    pub(in crate::midend::builder) fn try_peb_field_var(
        &self,
        ptr: &Varnode,
    ) -> Option<PreHirExpr> {
        let offset = self.resolve_peb_field_offset(ptr)?;
        let (name, is_pointer) = peb_field_name(offset)?;
        let ty = if is_pointer {
            type_from_size(self.options.pointer_size, false)
        } else {
            type_from_size(1, false)
        };
        Some(PreHirExpr::Cast {
            ty,
            expr: Box::new(PreHirExpr::Var(name.to_string())),
        })
    }

    fn resolve_peb_field_offset_inner(
        &self,
        ptr: &Varnode,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Option<i64> {
        let key = VarnodeKey::from(ptr);
        if !visiting.insert(key.clone()) {
            return None;
        }
        let resolved = match self.lookup_def_site(ptr).map(|(_, op)| op) {
            Some(op) => match op.opcode {
                PcodeOpcode::Copy
                | PcodeOpcode::Cast
                | PcodeOpcode::IntZExt
                | PcodeOpcode::IntSExt => {
                    self.resolve_peb_field_offset_inner(&op.inputs[0], visiting)
                }
                PcodeOpcode::IntAdd | PcodeOpcode::PtrAdd => {
                    if op.inputs.len() < 2 {
                        None
                    } else if let Some(offset) =
                        self.resolve_peb_field_offset_inner(&op.inputs[0], visiting)
                    {
                        self.resolve_constant_operand(&op.inputs[1])
                            .map(|delta| offset + delta)
                    } else if let Some(offset) =
                        self.resolve_peb_field_offset_inner(&op.inputs[1], visiting)
                    {
                        self.resolve_constant_operand(&op.inputs[0])
                            .map(|delta| offset + delta)
                    } else {
                        None
                    }
                }
                PcodeOpcode::Load if op.inputs.len() >= 2 => {
                    let teb_offset = self
                        .resolve_teb_field_offset_inner(&op.inputs[1], &mut HashSet::default())?;
                    let (name, _) = teb_field_name(teb_offset, self.options.is_64bit)?;
                    if name == "teb_ProcessEnvironmentBlock" {
                        Some(0)
                    } else {
                        None
                    }
                }
                _ => None,
            },
            None => None,
        };
        visiting.remove(&key);
        resolved
    }
}

/// Name for a well-known Windows TEB field at the given `FS_OFFSET`/
/// `GS_OFFSET`-relative byte offset, if any -- `None` for anything else
/// (still renders as a plain, correct `PreHirExpr::Load`, just without a
/// descriptive name; this table isn't meant to be exhaustive, only to
/// cover the handful of fields that come up often enough in practice to
/// be worth naming, especially the classic `PEB.BeingDebugged` anti-debug
/// check chain: `TEB.ProcessEnvironmentBlock` then `+0x2`). Offsets are
/// part of the stable, publicly-documented (if unofficial) portion of the
/// TEB/TIB layout that hasn't changed across Windows versions; x86 and
/// x64 have different offsets for the same field throughout, purely from
/// every preceding pointer-sized field differing in size.
fn teb_field_name(offset: i64, is_64bit: bool) -> Option<(&'static str, bool)> {
    // (name, is_pointer) -- `is_pointer` picks the `Cast` type
    // `try_teb_field_var` wraps the name in: most TEB fields worth
    // naming are themselves pointers (`ExceptionList`,
    // `StackBase`/`StackLimit`, `Self`, `ThreadLocalStoragePointer`,
    // `ProcessEnvironmentBlock`); `ClientId`'s two fields are `HANDLE`s
    // (pointer-sized but not really pointers) and `LastErrorValue` is a
    // plain `DWORD` -- both rendered as a 4-byte unsigned int rather than
    // a pointer type.
    Some(if is_64bit {
        match offset {
            0x00 => ("teb_ExceptionList", true),
            0x08 => ("teb_StackBase", true),
            0x10 => ("teb_StackLimit", true),
            0x30 => ("teb_Self", true),
            0x40 => ("teb_ClientId_ProcessId", false),
            0x48 => ("teb_ClientId_ThreadId", false),
            0x58 => ("teb_ThreadLocalStoragePointer", true),
            0x60 => ("teb_ProcessEnvironmentBlock", true),
            0x68 => ("teb_LastErrorValue", false),
            _ => return None,
        }
    } else {
        match offset {
            0x00 => ("teb_ExceptionList", true),
            0x04 => ("teb_StackBase", true),
            0x08 => ("teb_StackLimit", true),
            0x18 => ("teb_Self", true),
            0x20 => ("teb_ClientId_ProcessId", false),
            0x24 => ("teb_ClientId_ThreadId", false),
            0x2c => ("teb_ThreadLocalStoragePointer", true),
            0x30 => ("teb_ProcessEnvironmentBlock", true),
            0x34 => ("teb_LastErrorValue", false),
            _ => return None,
        }
    })
}

/// Name for a well-known field of the Process Environment Block (PEB),
/// reached via `TEB.ProcessEnvironmentBlock` (see [`teb_field_name`]), at
/// the given byte offset -- currently just `BeingDebugged`, the field the
/// classic `fs:/gs: -> TEB.ProcessEnvironmentBlock -> PEB+0x2` anti-debug
/// check chain reads. Unlike [`teb_field_name`], the offset is the same
/// on x86 and x64: `InheritedAddressSpace` and `ReadImageFileExecOptions`
/// are both single bytes at offsets 0x0/0x1 ahead of it, and neither
/// field's size depends on pointer width.
fn peb_field_name(offset: i64) -> Option<(&'static str, bool)> {
    match offset {
        0x02 => Some(("peb_BeingDebugged", false)),
        _ => None,
    }
}
