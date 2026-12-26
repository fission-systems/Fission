//! Argument-slot model from the language's default `.cspec` prototype.
//!
//! Every ISA difference the provenance walk needs is read from here: which
//! registers carry integer arguments, where stack arguments start, which
//! register returns, which registers survive a call, and how far the stack
//! pointer moves across one. No register is named in the analysis itself
//! (ADR 0009); names appear only in output, through [`RegisterNamer`].

use fission_cspec::{RegisterNamer, register_model_for_language};
use fission_loader::loader::LoadedBinary;
use fission_pcode_ir::Varnode;

use super::model::AbiSummary;

/// Where argument slot N lives at a call instruction (or at function entry).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SlotLocation {
    Register(Varnode),
    /// At `stack pointer + offset`.
    Stack(i64),
}

#[derive(Debug, Clone)]
pub(crate) struct ArgumentAbi {
    pub register_space: u64,
    pub ram_space: u64,
    pub int_params: Vec<u64>,
    pub slot_size: u32,
    pub pointer_size: u32,
    pub stack_pointer: Option<u64>,
    pub stack_arg_base: Option<i64>,
    pub extrapop: Option<i64>,
    pub return_offset: Option<u64>,
    pub unaffected: Vec<u64>,
    pub big_endian: bool,
    namer: RegisterNamer,
    summary: AbiSummary,
}

impl ArgumentAbi {
    /// `None` when the binary has no load spec, the language has no
    /// register model, or its cspec has no default prototype.
    pub fn for_binary(binary: &LoadedBinary, register_space: u64, ram_space: u64) -> Option<Self> {
        let load_spec = binary.load_spec()?;
        let language = load_spec.pair.language_id.as_str();
        let compiler_spec = load_spec.pair.compiler_spec_id.as_str();
        let register_model = register_model_for_language(language)?;
        let mut options = fission_cspec::seed_nir_render_options(binary);
        let register_map = register_model.to_sla_register_map();
        if !fission_cspec::apply::apply_cspec_for_pair(
            &mut options,
            language,
            compiler_spec,
            &register_map,
        ) {
            return None;
        }
        let namer = RegisterNamer::from_options(&options);
        let slot_size = namer.param_slot_size();
        let pointer_size = if options.pointer_size == 0 {
            slot_size
        } else {
            options.pointer_size
        };
        let mut unaffected = options.cspec_unaffected_offsets.clone();
        unaffected.sort_unstable();
        unaffected.dedup();
        let register_name = |offset: u64| {
            namer
                .hw_name_at(offset, slot_size)
                .unwrap_or_else(|| format!("reg_{offset:x}"))
        };
        let summary = AbiSummary {
            language: language.to_string(),
            compiler_spec: compiler_spec.to_string(),
            calling_convention: format!("{:?}", options.calling_convention),
            pointer_size,
            argument_registers: namer
                .int_param_offsets
                .iter()
                .map(|&offset| register_name(offset))
                .collect(),
            stack_argument_base: options.cspec_stack_arg_base,
            stack_pointer: options.cspec_stack_pointer_offset.map(register_name),
            return_register: options.cspec_return_offset.map(register_name),
            return_address_stack_size: options.cspec_extrapop,
        };
        Some(Self {
            register_space,
            ram_space,
            int_params: namer.int_param_offsets.clone(),
            slot_size,
            pointer_size,
            stack_pointer: options.cspec_stack_pointer_offset,
            stack_arg_base: options.cspec_stack_arg_base,
            extrapop: options.cspec_extrapop,
            return_offset: options.cspec_return_offset,
            unaffected,
            big_endian: !binary.is_little_endian(),
            namer,
            summary,
        })
    }

    pub fn summary(&self) -> &AbiSummary {
        &self.summary
    }

    fn register(&self, offset: u64) -> Varnode {
        Varnode {
            space_id: self.register_space,
            offset,
            size: self.slot_size,
            is_constant: false,
            constant_val: 0,
        }
    }

    pub fn stack_pointer_varnode(&self) -> Option<Varnode> {
        self.stack_pointer.map(|offset| self.register(offset))
    }

    /// Slot N relative to the stack pointer at the call instruction, which
    /// is also the callee's entry stack pointer.
    pub fn slot_location(&self, slot: usize) -> Option<SlotLocation> {
        if let Some(&offset) = self.int_params.get(slot) {
            return Some(SlotLocation::Register(self.register(offset)));
        }
        let base = self.stack_arg_base?;
        let index = i64::try_from(slot - self.int_params.len()).ok()?;
        Some(SlotLocation::Stack(
            base + index * i64::from(self.slot_size),
        ))
    }

    /// The argument slot an entry frame offset belongs to, when it lies in
    /// the incoming-argument area.
    pub fn stack_slot_for_entry_offset(&self, offset: i64) -> Option<usize> {
        let base = self.stack_arg_base?;
        let size = i64::from(self.slot_size);
        if offset < base || (offset - base) % size != 0 {
            return None;
        }
        usize::try_from((offset - base) / size)
            .ok()
            .map(|index| self.int_params.len() + index)
    }

    pub fn is_register(&self, varnode: &Varnode) -> bool {
        !varnode.is_constant && varnode.space_id == self.register_space
    }

    pub fn is_stack_pointer(&self, varnode: &Varnode) -> bool {
        self.is_register(varnode) && Some(varnode.offset) == self.stack_pointer
    }

    pub fn is_return_register(&self, varnode: &Varnode) -> bool {
        self.is_register(varnode) && Some(varnode.offset) == self.return_offset
    }

    /// Registers the callee must preserve. The stack pointer is restored by
    /// the call/return contract and handled separately.
    pub fn survives_call(&self, varnode: &Varnode) -> bool {
        self.is_register(varnode) && self.unaffected.binary_search(&varnode.offset).is_ok()
    }

    pub fn param_index_of_register(&self, varnode: &Varnode) -> Option<usize> {
        if !self.is_register(varnode) {
            return None;
        }
        self.int_params
            .iter()
            .position(|&offset| offset == varnode.offset)
    }

    pub fn storage_name(&self, slot: usize) -> String {
        match self.slot_location(slot) {
            Some(SlotLocation::Register(varnode)) => self
                .namer
                .hw_name_at(varnode.offset, varnode.size)
                .unwrap_or_else(|| format!("reg_{:x}", varnode.offset)),
            Some(SlotLocation::Stack(offset)) => format!("stack+{offset}"),
            None => "unplaced".to_string(),
        }
    }
}
