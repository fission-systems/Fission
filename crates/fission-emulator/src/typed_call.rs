//! Marshal a known fixed prototype into the real guest register and stack
//! state. This API deliberately does not replace integer HLE call helpers or
//! infer a prototype from the state it is meant to verify.

use anyhow::{Context, Result, bail, ensure};

use crate::Emulator;
use crate::arch::typed_abi::{
    AbiBytes, AbiLocation, AbiType, AbiValue, ArgumentLocation, HomogeneousAggregate,
    PreservedFpRegister, Q, TypedAbi, TypedCallLayout, VariadicCallLayout,
};

/// Entry/exit snapshot with only the ABI-defined preserved bits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreservedFpState {
    values: Vec<(PreservedFpRegister, u128)>,
}

impl PreservedFpState {
    /// Name every changed preserved slice; reject cross-profile comparisons.
    pub fn changed(&self, after: &Self) -> Result<Vec<&'static str>> {
        ensure!(
            self.values.len() == after.values.len(),
            "different preserved FP profiles"
        );
        let mut changed = Vec::new();
        for ((reg, before), (other, after)) in self.values.iter().zip(&after.values) {
            ensure!(reg == other, "different preserved FP profiles");
            if before != after {
                changed.push(reg.name);
            }
        }
        Ok(changed)
    }
}

impl Emulator {
    fn typed_abi(&self) -> Result<TypedAbi> {
        ensure!(
            self.arch.pointer_size == 8 && !self.state.spaces_layout.big_endian,
            "typed call ABI currently requires a little-endian 64-bit target"
        );
        let abi = self
            .arch
            .cc
            .typed_abi()
            .context("typed call ABI is not modeled for this calling convention")?;
        // The AArch64 descriptor also covers non-ELF targets; do not apply
        // the ELF stack rules to Darwin or Windows by accident.
        if abi == TypedAbi::Aapcs64 && !self.binary.format.to_ascii_uppercase().contains("ELF") {
            bail!("typed AAPCS64 calls currently require an ELF image");
        }
        Ok(abi)
    }

    /// Capture actual guest register bytes, never truncated u64 reads of XMM.
    pub fn snapshot_preserved_fp(&mut self) -> Result<PreservedFpState> {
        let mut values = Vec::new();
        for reg in self.typed_abi()?.preserved_fp_registers() {
            let bits = self
                .read_typed_location(AbiLocation::Register(reg.name), reg.ty, 0)?
                .bits;
            values.push((reg, bits & reg.mask));
        }
        Ok(PreservedFpState { values })
    }

    /// Snapshot the FP preservation contract when this target has a modeled
    /// ordinary typed ABI. Unsupported ABIs are distinct from a failed read
    /// of a supported profile: the latter must propagate as an error.
    pub fn snapshot_preserved_fp_if_supported(&mut self) -> Result<Option<PreservedFpState>> {
        if self.typed_abi().is_err() {
            return Ok(None);
        }
        self.snapshot_preserved_fp().map(Some)
    }

    /// Seed only preserved SIMD slices with nonzero, distinct byte patterns
    /// to expose zero-clobber bugs. Control registers must remain untouched.
    /// This is for independently constructed test callers, not live guests.
    pub fn seed_preserved_simd(&mut self) -> Result<()> {
        for (i, reg) in self
            .typed_abi()?
            .preserved_fp_registers()
            .into_iter()
            .enumerate()
        {
            if !matches!(reg.ty, AbiType::Vector64 | AbiType::Vector128) {
                continue;
            }
            let mut bytes = [0u8; 16];
            for (j, byte) in bytes[..reg.ty.bytes()].iter_mut().enumerate() {
                *byte = 1 + (i * 16 + j) as u8;
            }
            self.write_typed_location(
                AbiLocation::Register(reg.name),
                AbiValue {
                    ty: reg.ty,
                    bits: u128::from_le_bytes(bytes),
                },
                0,
            )?;
        }
        Ok(())
    }

    /// Plan a non-variadic call before reserving its caller-owned stack area.
    /// The supplied types must come from a trusted, complete prototype.
    pub fn typed_call_layout(&self, types: &[AbiType]) -> Result<TypedCallLayout> {
        ensure!(
            types.iter().all(|ty| ty.fits_scalar_carrier()),
            "non-scalar values require byte ABI values"
        );
        self.typed_byte_call_layout(types)
    }

    /// Fixed-prototype raw-byte ABI. Wide vectors and x87 extended are supported only for
    /// SysV AMD64, not Win64 vectorcall or AAPCS64 SVE.
    pub fn typed_byte_call_layout(&self, types: &[AbiType]) -> Result<TypedCallLayout> {
        let abi = self.typed_abi()?;
        for ty in types {
            match ty {
                AbiType::Homogeneous(_) | AbiType::Composite(_) => ensure!(
                    abi == TypedAbi::Aapcs64,
                    "record aggregate requires ELF AAPCS64"
                ),
                AbiType::Vector256 | AbiType::Vector512 | AbiType::X87Extended => ensure!(
                    abi == TypedAbi::SysV64,
                    "wide vector or x87 ABI requires SysV AMD64"
                ),
                _ => (),
            }
        }
        Ok(abi.layout(self.arch.cc.as_ref(), types))
    }

    /// Plan an explicitly variadic call whose unnamed values are already
    /// promoted. This never infers the fixed prefix from the argument values.
    pub fn typed_variadic_call_layout(
        &self,
        types: &[AbiType],
        fixed_count: usize,
    ) -> Result<VariadicCallLayout> {
        self.typed_abi()?
            .variadic_layout(self.arch.cc.as_ref(), types, fixed_count)
            .context("invalid variadic prefix or unpromoted unnamed argument")
    }

    /// Byte-exact variadic ELF AAPCS64 call with already-promoted unnamed
    /// scalar values and independently classified by-value records.
    pub fn typed_variadic_byte_call_layout(
        &self,
        types: &[AbiType],
        fixed_count: usize,
    ) -> Result<TypedCallLayout> {
        ensure!(
            self.typed_abi()? == TypedAbi::Aapcs64,
            "byte variadic record ABI requires ELF AAPCS64"
        );
        let tail = types
            .get(fixed_count..)
            .context("invalid variadic prefix")?;
        ensure!(
            !tail
                .iter()
                .any(|ty| matches!(ty, AbiType::I8 | AbiType::I16 | AbiType::F32)),
            "unpromoted variadic argument"
        );
        self.typed_byte_call_layout(types)
    }

    pub fn set_typed_variadic_byte_call_frame(
        &mut self,
        args: &[AbiBytes],
        fixed_count: usize,
        return_to: u64,
    ) -> Result<()> {
        let types = args.iter().map(AbiBytes::ty).collect::<Vec<_>>();
        let layout = self.typed_variadic_byte_call_layout(&types, fixed_count)?;
        self.write_byte_frame(args, return_to, &layout)
    }

    fn typed_location(&self, loc: AbiLocation, len: usize, sp: u64) -> Result<(u64, u64)> {
        match loc {
            AbiLocation::Register(name) => {
                let (space, offset, size) = self.register_location(name)?;
                ensure!(
                    len <= size as usize,
                    "typed ABI carrier {name} is smaller than the value"
                );
                // All profiles supported by typed_abi() are little endian.
                Ok((space, offset))
            }
            AbiLocation::Stack(offset) => {
                let address = sp
                    .checked_add(offset)
                    .context("typed stack address overflow")?;
                Ok((self.state.ram_space(), address))
            }
        }
    }

    fn write_typed_location(&mut self, loc: AbiLocation, value: AbiValue, sp: u64) -> Result<()> {
        let len = value.ty.bytes();
        ensure!(
            AbiValue::new(value.ty, value.bits).is_some(),
            "invalid scalar ABI value"
        );
        let (space, offset) = self.typed_location(loc, len, sp)?;
        // Preserve unspecified upper register bits. The ABI only promises
        // the low bytes, not a particular upper-lane fill.
        self.state
            .write_space(space, offset, &value.bits.to_le_bytes()[..len])
    }

    fn read_typed_location(&mut self, loc: AbiLocation, ty: AbiType, sp: u64) -> Result<AbiValue> {
        let len = ty.bytes();
        ensure!(
            ty.fits_scalar_carrier(),
            "non-scalar value requires byte ABI return"
        );
        let (space, offset) = self.typed_location(loc, len, sp)?;
        let raw = self.state.read_space(space, offset, len)?;
        let mut bytes = [0; 16];
        bytes[..len].copy_from_slice(&raw);
        Ok(AbiValue {
            ty,
            bits: u128::from_le_bytes(bytes),
        })
    }

    /// Set up a known fixed-prototype call at the current callee entry SP.
    /// The caller must first reserve `typed_call_layout(...).stack_bytes`
    /// mapped writable bytes beginning at that SP and honor its alignment.
    /// Like set_call_frame, this does not move SP or PC. Memory errors may
    /// leave a partially written frame.
    pub fn set_typed_call_frame(&mut self, args: &[AbiValue], return_to: u64) -> Result<()> {
        let types: Vec<_> = args.iter().map(|v| v.ty).collect();
        let layout = self.typed_call_layout(&types)?;
        self.write_typed_frame(args, return_to, &layout)
    }

    /// Same entry-SP contract as set_typed_call_frame, with ABI-specific
    /// hidden/copy register writes for a variadic function.
    pub fn set_typed_variadic_call_frame(
        &mut self,
        args: &[AbiValue],
        fixed_count: usize,
        return_to: u64,
    ) -> Result<()> {
        let types: Vec<_> = args.iter().map(|v| v.ty).collect();
        let plan = self.typed_variadic_call_layout(&types, fixed_count)?;
        let sp = self.read_register_u64(self.arch.sp_reg)?;
        // Resolve all additional carriers before touching the guest frame.
        if plan.vector_register_count.is_some() {
            self.typed_location(AbiLocation::Register("al"), 1, sp)?;
        }
        for &(_, reg) in &plan.integer_copies {
            self.typed_location(AbiLocation::Register(reg), 8, sp)?;
        }
        self.write_typed_frame(args, return_to, &plan.frame)?;
        for (index, reg) in plan.integer_copies {
            let arg = args[index];
            // Only the low 32 bits of a named float are defined; zero the
            // other half of its GPR copy deterministically.
            self.write_typed_location(
                AbiLocation::Register(reg),
                AbiValue {
                    ty: AbiType::I64,
                    bits: arg.bits,
                },
                sp,
            )?;
        }
        if let Some(count) = plan.vector_register_count {
            self.write_typed_location(
                AbiLocation::Register("al"),
                AbiValue {
                    ty: AbiType::I8,
                    bits: count.into(),
                },
                sp,
            )?;
        }
        Ok(())
    }

    fn write_typed_frame(
        &mut self,
        args: &[AbiValue],
        return_to: u64,
        layout: &TypedCallLayout,
    ) -> Result<()> {
        let bytes: Result<Vec<_>> = args
            .iter()
            .map(|arg| {
                ensure!(
                    AbiValue::new(arg.ty, arg.bits).is_some(),
                    "argument bits exceed declared ABI width"
                );
                AbiBytes::new(arg.ty, arg.bits.to_le_bytes()[..arg.ty.bytes()].to_vec())
                    .context("invalid scalar ABI value")
            })
            .collect();
        self.write_byte_frame(&bytes?, return_to, layout)
    }

    /// Set a fixed-prototype call from exact-width bytes. The supplied entry
    /// SP must meet the full alignment in typed_byte_call_layout.
    pub fn set_typed_byte_call_frame(&mut self, args: &[AbiBytes], return_to: u64) -> Result<()> {
        let types: Vec<_> = args.iter().map(AbiBytes::ty).collect();
        let layout = self.typed_byte_call_layout(&types)?;
        self.write_byte_frame(args, return_to, &layout)
    }

    fn composite_locations(
        &self,
        ty: AbiType,
        first: u8,
        count: u8,
    ) -> Result<Vec<(u64, u64, usize)>> {
        let AbiType::Composite(agg) = ty else {
            bail!("invalid composite carrier");
        };
        ensure!(
            self.typed_abi()? == TypedAbi::Aapcs64 && count as usize == agg.register_count(),
            "invalid composite register count"
        );
        let bank = self.arch.cc.arg_regs();
        let regs = bank
            .get(first as usize..first as usize + count as usize)
            .context("composite exceeds GPR bank")?;
        regs.iter()
            .enumerate()
            .map(|(i, &name)| {
                let len = (agg.size() - i * 8).min(8);
                let (space, offset) = self.typed_location(AbiLocation::Register(name), len, 0)?;
                Ok((space, offset, len))
            })
            .collect()
    }
    fn write_composite(&mut self, value: &AbiBytes, first: u8, count: u8) -> Result<()> {
        let locations = self.composite_locations(value.ty(), first, count)?;
        for ((space, offset, len), bytes) in locations.into_iter().zip(value.bytes().chunks(8)) {
            ensure!(len == bytes.len(), "composite byte count mismatch");
            self.state.write_space(space, offset, bytes)?;
        }
        Ok(())
    }
    fn read_composite(&mut self, ty: AbiType, first: u8, count: u8) -> Result<AbiBytes> {
        let locations = self.composite_locations(ty, first, count)?;
        let mut bytes = Vec::with_capacity(ty.bytes());
        for (space, offset, len) in locations {
            bytes.extend(self.state.read_space(space, offset, len)?);
        }
        AbiBytes::new(ty, bytes).context("invalid composite value")
    }

    fn homogeneous_locations(&self, ty: AbiType, first: u8, count: u8) -> Result<Vec<(u64, u64)>> {
        let AbiType::Homogeneous(agg) = ty else {
            bail!("invalid homogeneous aggregate carrier");
        };
        ensure!(
            self.typed_abi()? == TypedAbi::Aapcs64 && count as usize == agg.count(),
            "invalid homogeneous aggregate register count"
        );
        let regs = Q
            .get(first as usize..first as usize + agg.count())
            .context("homogeneous aggregate exceeds vector bank")?;
        regs.iter()
            .map(|&reg| self.typed_location(AbiLocation::Register(reg), agg.member_bytes(), 0))
            .collect()
    }

    fn write_homogeneous(&mut self, arg: &AbiBytes, first: u8, count: u8) -> Result<()> {
        let AbiType::Homogeneous(agg) = arg.ty() else {
            bail!("invalid homogeneous aggregate value");
        };
        let regs = self.homogeneous_locations(arg.ty(), first, count)?;
        for ((space, offset), bytes) in regs
            .into_iter()
            .zip(arg.bytes().chunks_exact(agg.member_bytes()))
        {
            self.state.write_space(space, offset, bytes)?;
        }
        Ok(())
    }

    fn read_homogeneous(
        &mut self,
        agg: HomogeneousAggregate,
        first: u8,
        count: u8,
    ) -> Result<AbiBytes> {
        let ty = AbiType::Homogeneous(agg);
        let regs = self.homogeneous_locations(ty, first, count)?;
        let mut bytes = Vec::with_capacity(ty.bytes());
        for (space, offset) in regs {
            bytes.extend(self.state.read_space(space, offset, agg.member_bytes())?);
        }
        AbiBytes::new(ty, bytes).context("invalid homogeneous aggregate value")
    }

    fn write_byte_frame(
        &mut self,
        args: &[AbiBytes],
        return_to: u64,
        layout: &TypedCallLayout,
    ) -> Result<()> {
        let sp = self.read_register_u64(self.arch.sp_reg)?;
        ensure!(
            sp % layout.entry_sp_alignment == layout.entry_sp_remainder(),
            "misaligned typed call entry SP"
        );
        sp.checked_add(layout.stack_bytes)
            .context("typed call frame overflows address space")?;
        for (arg, &loc) in args.iter().zip(&layout.arguments) {
            match loc {
                ArgumentLocation::HomogeneousRegisters { first, count } => {
                    self.homogeneous_locations(arg.ty(), first, count)?;
                }
                ArgumentLocation::CompositeRegisters { first, count } => {
                    self.composite_locations(arg.ty(), first, count)?;
                }
                ArgumentLocation::Direct(loc) => {
                    self.typed_location(loc, arg.bytes().len(), sp)?;
                }
                ArgumentLocation::Indirect { pointer, .. } => {
                    self.typed_location(pointer, 8, sp)?;
                }
            }
        }
        self.set_call_frame(&[], return_to)?;
        for (arg, &loc) in args.iter().zip(&layout.arguments) {
            let destination = match loc {
                ArgumentLocation::HomogeneousRegisters { first, count } => {
                    self.write_homogeneous(arg, first, count)?;
                    continue;
                }
                ArgumentLocation::CompositeRegisters { first, count } => {
                    self.write_composite(arg, first, count)?;
                    continue;
                }
                ArgumentLocation::Direct(loc) => loc,
                ArgumentLocation::Indirect { copy_offset, .. } => AbiLocation::Stack(copy_offset),
            };
            let (space, offset) = self.typed_location(destination, arg.bytes().len(), sp)?;
            self.state.write_space(space, offset, arg.bytes())?;
            if let ArgumentLocation::Indirect {
                pointer,
                copy_offset,
            } = loc
            {
                self.write_typed_location(
                    pointer,
                    AbiValue {
                        ty: AbiType::I64,
                        bits: (sp + copy_offset).into(),
                    },
                    sp,
                )?;
            }
        }
        Ok(())
    }

    /// Read fixed-prototype arguments without truncating wide vector values.
    pub fn read_typed_byte_args(&mut self, types: &[AbiType]) -> Result<Vec<AbiBytes>> {
        let layout = self.typed_byte_call_layout(types)?;
        let sp = self.read_register_u64(self.arch.sp_reg)?;
        ensure!(
            sp % layout.entry_sp_alignment == layout.entry_sp_remainder(),
            "misaligned typed call entry SP"
        );
        types
            .iter()
            .zip(layout.arguments)
            .map(|(&ty, loc)| {
                let (loc, base) = match loc {
                    ArgumentLocation::HomogeneousRegisters { first, count } => {
                        let AbiType::Homogeneous(agg) = ty else {
                            bail!("invalid homogeneous carrier");
                        };
                        return self.read_homogeneous(agg, first, count);
                    }
                    ArgumentLocation::CompositeRegisters { first, count } => {
                        return self.read_composite(ty, first, count);
                    }
                    ArgumentLocation::Direct(loc) => (loc, sp),
                    ArgumentLocation::Indirect { pointer, .. } => {
                        let address =
                            self.read_typed_location(pointer, AbiType::I64, sp)?.bits as u64;
                        ensure!(
                            address % 16 == 0,
                            "misaligned Win64 indirect vector argument"
                        );
                        (AbiLocation::Stack(0), address)
                    }
                };
                let (space, offset) = self.typed_location(loc, ty.bytes(), base)?;
                AbiBytes::new(ty, self.state.read_space(space, offset, ty.bytes())?)
                    .context("invalid byte ABI value")
            })
            .collect()
    }

    /// Read/write fixed-prototype return carriers at their complete width.
    pub fn read_typed_byte_return(&mut self, ty: AbiType) -> Result<AbiBytes> {
        self.typed_byte_call_layout(&[ty])?;
        if let AbiType::Homogeneous(agg) = ty {
            return self.read_homogeneous(agg, 0, agg.count() as u8);
        }
        if let AbiType::Composite(agg) = ty {
            return self.read_composite(ty, 0, agg.register_count() as u8);
        }
        let loc = self.typed_abi()?.return_location(self.arch.cc.as_ref(), ty);
        let (space, offset) = self.typed_location(loc, ty.bytes(), 0)?;
        AbiBytes::new(ty, self.state.read_space(space, offset, ty.bytes())?)
            .context("invalid byte ABI return")
    }

    pub fn write_typed_byte_return(&mut self, value: &AbiBytes) -> Result<()> {
        self.typed_byte_call_layout(&[value.ty()])?;
        if let AbiType::Homogeneous(agg) = value.ty() {
            return self.write_homogeneous(value, 0, agg.count() as u8);
        }
        if let AbiType::Composite(agg) = value.ty() {
            return self.write_composite(value, 0, agg.register_count() as u8);
        }
        let loc = self
            .typed_abi()?
            .return_location(self.arch.cc.as_ref(), value.ty());
        let (space, offset) = self.typed_location(loc, value.bytes().len(), 0)?;
        self.state.write_space(space, offset, value.bytes())
    }

    /// Observe fixed-prototype arguments at callee entry, using the actual
    /// pointer stored in an indirect argument slot rather than assuming a
    /// particular caller's temporary address.
    pub fn read_typed_args(&mut self, types: &[AbiType]) -> Result<Vec<AbiValue>> {
        self.typed_call_layout(types)?;
        self.read_typed_byte_args(types)?
            .into_iter()
            .map(|arg| {
                let mut bytes = [0; 16];
                bytes[..arg.bytes().len()].copy_from_slice(arg.bytes());
                AbiValue::new(arg.ty(), u128::from_le_bytes(bytes))
                    .context("invalid scalar ABI value")
            })
            .collect()
    }

    /// Read only the defined bits of the return carrier, including all 128
    /// bits of a short SIMD result.
    pub fn read_typed_return(&mut self, ty: AbiType) -> Result<AbiValue> {
        self.typed_call_layout(&[ty])?;
        let loc = self.typed_abi()?.return_location(self.arch.cc.as_ref(), ty);
        self.read_typed_location(loc, ty, 0)
    }

    /// Set a return value for a callee with a known fixed prototype.
    pub fn write_typed_return(&mut self, value: AbiValue) -> Result<()> {
        ensure!(
            AbiValue::new(value.ty, value.bits).is_some(),
            "return bits exceed declared ABI width"
        );
        let loc = self
            .typed_abi()?
            .return_location(self.arch.cc.as_ref(), value.ty);
        self.write_typed_location(loc, value, 0)
    }
}
