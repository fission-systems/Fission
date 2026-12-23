//! ELF runtime callback hint recovery (`__libc_start_main`).

use super::*;
use crate::analysis::callgraph::CallGraph;
use crate::analysis::control_flow_facts::{decode_memory_context_for, function_max_bytes};
use crate::analysis::runtime_callback::{
    entry_register_namer, is_libc_start_main_symbol, runtime_callback_from_entry_pcode,
};
use crate::analysis::xrefs::XrefDatabase;
use fission_analysis_db::{
    CheckedProgramView, FactSource, ProgramJoinError, ProgramSnapshot, RejectedRow,
    SnapshotIntegrityIssue, SnapshotPublication, SymbolKind,
};
use fission_cspec::{infer_entry_register_param_arity, register_model_for_language};
use fission_knowledge::provenance::knowledge_provenance_enabled;
use fission_knowledge::{
    FKB_SOURCE, FissionKnowledge, KnowledgeKind, KnowledgeProvenance, KnowledgeRecord,
    KnowledgeStatus, LEGACY_FUNCTIONDB_SOURCE,
};
use fission_loader::loader::LoadedBinary;
use fission_loader::loader::types::{
    DwarfFrameBase, DwarfFunctionInfo, InferredFieldInfo, InferredTypeInfo, PdbFunctionInfo,
};
use fission_signatures::fidbf::{FidRelationContext, FidbfDatabase};
use fission_signatures::functiondb::{FunctionDatabase, discover_function_databases};
use fission_signatures::{FidDatabaseSet, fid::FidDatabase};
use fission_sleigh::runtime::{
    DecodeContract, DecodeStopReason, DecodedPcodeFunction, RuntimeSleighFrontend,
};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

impl FactStore {
    /// Recover the program callback passed by an ELF entry routine to
    /// `__libc_start_main`, then type only callback parameters whose own
    /// p-code independently proves they are consumed.
    ///
    /// The import name identifies the documented runtime contract; callback
    /// identity comes from same-block reaching definitions of the first cspec
    /// parameter slot. Function names, instruction mnemonics, benchmark rows,
    /// and ISA-local register spellings are deliberately absent.
    pub(super) fn ingest_elf_runtime_callback_hints(&mut self, binary: &LoadedBinary) {
        let program = self.program();
        if !program
            .binary()
            .format
            .to_ascii_lowercase()
            .starts_with("elf")
            || program.binary().entry_point == 0
        {
            return;
        }

        let import_slots = libc_start_main_import_slots(program);
        if import_slots.is_empty() {
            return;
        }

        let Some(register_namer) = entry_register_namer(binary) else {
            return;
        };
        let Some(load_spec) = binary.load_spec() else {
            return;
        };

        let Some(frontend) = RuntimeSleighFrontend::new_for_load_spec(load_spec).ok() else {
            return;
        };
        let Some(entry) = self.decode_runtime_contract_function(
            binary,
            &frontend,
            program.binary().entry_point,
            128,
        ) else {
            return;
        };
        let internal_entries = program
            .functions()
            .iter()
            .filter(|function| !function.is_import && function.entry != 0)
            .map(|function| function.entry)
            .collect::<HashSet<_>>();
        let Some(callback) = runtime_callback_from_entry_pcode(
            &entry.function,
            &register_namer,
            &import_slots,
            Some(&internal_entries),
        ) else {
            return;
        };

        let Some(callback_pcode) = self.decode_runtime_contract_function(
            binary,
            &frontend,
            callback,
            FID_INSTRUCTION_LIMIT,
        ) else {
            return;
        };
        let arity = infer_entry_register_param_arity(&callback_pcode.function, &register_namer);
        if arity.is_none_or(|arity| arity < 2) {
            return;
        }

        self.ingest_name_fact(callback, "main".to_string(), FactProvenance::NativeMetadata);

        let mut param_names = vec!["argc".to_string(), "argv".to_string()];
        let mut param_type_names =
            HashMap::from([(0, "int".to_string()), (1, "char **".to_string())]);
        if arity.is_some_and(|a| a >= 3) {
            param_names.push("envp".to_string());
            param_type_names.insert(2, "char **".to_string());
        }

        self.record_structuring_hints(
            callback,
            fission_midend_core::NirFunctionHints {
                param_names,
                param_type_names,
                return_type_name: Some("int".to_string()),
                ..Default::default()
            },
        );
    }

    fn decode_runtime_contract_function(
        &self,
        binary: &LoadedBinary,
        frontend: &RuntimeSleighFrontend,
        address: u64,
        instruction_limit: usize,
    ) -> Option<Arc<DecodedPcodeFunction>> {
        let address_state = frontend.normalize_low_bit_code_address(address);
        let context_override = crate::analysis::decode_context_for_address(
            binary,
            frontend,
            address,
            address_state.context_override,
        );
        if let Some(cached) =
            self.get_cached_decoded_function_with_context(address, context_override)
        {
            return Some(cached);
        }
        let max_bytes = function_max_bytes(binary, address_state.address, 4096);
        let bytes = binary.view_bytes(address_state.address, max_bytes)?;
        let memory_context = decode_memory_context_for(binary, address_state.address, max_bytes);
        let decoded = Arc::new(
            frontend
                .lift_raw_pcode_function_with_context_and_memory_context(
                    bytes,
                    address_state.address,
                    DecodeContract::decomp_function(instruction_limit),
                    &memory_context,
                    context_override,
                )
                .ok()?,
        );
        self.cache_decoded_function_if_complete_with_context(address, context_override, &decoded);
        Some(decoded)
    }
}
