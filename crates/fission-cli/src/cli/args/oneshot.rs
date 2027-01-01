use std::path::PathBuf;

/// Internal normalized one-shot execution arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OneShotArgs {
    pub binary: PathBuf,
    pub address: Option<u64>,
    pub list: bool,
    pub list_facts: bool,
    pub info: bool,
    pub sections: bool,
    pub imports: bool,
    pub exports: bool,
    /// Run packer/compiler/language detection for `info`.
    pub info_detections: bool,
    /// Emit structured loader identity report (entropy, overlay, import/section hints with evidence).
    pub info_identity: bool,
    pub strings: Option<usize>,
    pub disasm: Option<u64>,
    pub disasm_function: Option<u64>,
    /// `disasm --name`: `function_name` is the disassembly target and is
    /// resolved to an address (into `disasm` or `disasm_function`) once the
    /// binary is loaded. `disasm_whole_function` carries `--function`.
    pub disasm_by_name: bool,
    pub disasm_whole_function: bool,
    pub raw_pcode: Option<u64>,
    pub raw_pcode_max_bytes: usize,
    pub raw_pcode_instruction_limit: usize,
    pub raw_pcode_continue_past_indirect: bool,
    pub raw_pcode_optimize: bool,
    pub pcode_stages: Option<u64>,
    pub pcode_stages_max_bytes: usize,
    pub pcode_stages_instruction_limit: usize,
    pub pcode_stages_strict_indirect_stop: bool,
    pub nir_stats: Option<u64>,
    pub nir_stats_max_bytes: usize,
    pub nir_stats_instruction_limit: usize,
    pub nir_stats_strict_indirect_stop: bool,
    pub pcode_topology: Option<u64>,
    pub pcode_topology_max_bytes: usize,
    pub pcode_topology_instruction_limit: usize,
    pub pcode_topology_strict_indirect_stop: bool,
    pub count: usize,
    /// `decomp --lang`: the syntax the output surface is printed in.
    pub output_language: fission_decompiler::OutputLanguage,
    /// Also capture/emit the pre-structuring snapshot carried by the typed
    /// render result (`decomp --prehir`).
    pub prehir: bool,
    pub output: Option<PathBuf>,
    pub json: bool,
    pub verbose: bool,
    pub no_header: bool,
    pub ghidra_compat: bool,
    pub no_warnings: bool,
    /// `decomp --no-stats` (alias `--brief`): omit telemetry lists from JSON rows.
    pub no_stats: bool,
    pub benchmark: bool,
    pub decomp_all: bool,
    pub project: bool,
    pub strings_xrefs: bool,
    pub strings_context: bool,
    pub strings_contains: Option<String>,
    pub strings_sections: Vec<String>,
    pub hex_addr: Option<u64>,
    /// `decomp --name` (resolved to `address`) or `disasm --name` (resolved to
    /// `disasm`/`disasm_function`) once the binary is loaded.
    pub function_name: Option<String>,
    pub search: Option<crate::cli::oneshot::SearchQuery>,
    pub patch: Option<crate::cli::oneshot::PatchRequest>,
    pub arch: Option<String>,
    /// `--member`: which `ar` archive member to load.
    pub member: Option<String>,
    pub hex_count: usize,
    pub decomp_limit: Option<usize>,
    pub decomp_jobs: Option<usize>,
    pub include_nonuser_functions: bool,
    pub timeout_ms: Option<u64>,
    /// `decomp --work-limit` overrides, in command-line order.
    pub work_limits: Vec<super::WorkLimitFlag>,
    pub preview_candidate_inventory: bool,
    pub preview_candidate_limit: Option<usize>,
    pub preview_candidate_scan_batch: bool,
    pub addresses_file: Option<PathBuf>,
    pub functions_limit: Option<usize>,
    pub chunk_size: Option<usize>,
    pub output_jsonl: Option<PathBuf>,
    pub summary_json: Option<PathBuf>,
    pub resume_from: Option<PathBuf>,
    pub quiet_batch_errors: bool,
    pub emit_function_facts_inventory: bool,
    /// Emit the canonical typed program metadata snapshot.
    pub emit_program_metadata: bool,
    /// Include the reconstruction ledger in program metadata.
    pub reconstruction: bool,
    /// Canonical `xrefs` subcommand (merged loader + optional disassembly layer).
    pub xrefs_cmd: bool,
    /// Loader seeds only (`xrefs --no-disassembly`).
    pub xref_no_disassembly: bool,
    /// Include bounded value-set xrefs from lifted p-code (`xrefs --pcode`).
    pub xref_pcode: bool,
    /// Optional function VA for JSON slice (`xrefs --function`).
    pub xref_function: Option<u64>,
    /// `xrefs --to`: report only references whose target is this address.
    pub xref_to: Option<u64>,
    /// Embed xref summary into `info --json` (`info --xrefs`).
    pub info_xrefs: bool,
    /// Embed stage metric/evidence bundle in JSON (`decomp`); requires `--json` or `--benchmark`.
    pub debug_decomp: bool,
    /// Write the same debug bundle to a JSON file (works without embedding).
    pub debug_decomp_bundle: Option<PathBuf>,
    /// Canonical `callgraph` subcommand.
    pub callgraph_cmd: bool,
    pub callgraph_function: Option<u64>,
    /// Canonical `identify` subcommand (library function identification).
    pub identify_cmd: bool,
    /// Optional single function VA to identify (`identify --function`).
    pub identify_function: Option<u64>,
    /// `types` / `whatis`: a query over the loaded binary's facts.
    pub lookup: Option<crate::cli::oneshot::LookupQuery>,
    /// Canonical `leads` subcommand.
    pub leads: Option<crate::cli::oneshot::LeadsOptions>,
    /// Canonical `similar` subcommand (fuzzy function similarity).
    pub similar_cmd: bool,
    /// Optional single function VA to query (`similar --function`); reports
    /// every other discovered function's similarity instead of all-pairs.
    pub similar_function: Option<u64>,
    /// Max similar matches to report per function (`similar --top`).
    pub similar_top_k: usize,
    /// Query an on-disk cross-binary function-feature index.
    pub similar_index: Option<PathBuf>,
    /// Upsert the current binary's lifted functions into this feature index.
    pub similar_update_index: Option<PathBuf>,
    /// Force a specific SLEIGH language ID instead of auto-detecting one
    /// (global `--language` flag, canonical parser only).
    pub language_override: Option<String>,
    /// Global `--library-path` directories, searched for the DLLs a PE imports
    /// from (canonical parser only).
    pub library_paths: Vec<PathBuf>,
    /// `--base`: load the file as a raw image mapped here.
    pub raw_base: Option<u64>,
    /// `--entry`: the raw image's entry point (defaults to `raw_base`).
    pub raw_entry: Option<u64>,
    /// Analysis database to read decisions from; `None` means the default
    /// beside the binary.
    pub analysis_db: Option<PathBuf>,
    /// Ignore the analysis database.
    pub no_analysis_db: bool,
    /// `--no-unpack`: analyse a packed file's own bytes.
    pub no_unpack: bool,
}

impl OneShotArgs {
    /// The global flags that decide which program is loaded; see
    /// `oneshot::load`.
    pub fn load_flags(&self) -> super::GlobalLoadFlags {
        super::GlobalLoadFlags {
            language: self.language_override.clone(),
            arch: self.arch.clone(),
            member: self.member.clone(),
            raw_base: self.raw_base,
            raw_entry: self.raw_entry,
            library_paths: self.library_paths.clone(),
            analysis_db: self.analysis_db.clone(),
            no_analysis_db: self.no_analysis_db,
        }
    }
}

impl Default for OneShotArgs {
    fn default() -> Self {
        Self {
            binary: PathBuf::default(),
            address: None,
            list: false,
            list_facts: false,
            info: false,
            sections: false,
            imports: false,
            exports: false,
            info_detections: false,
            info_identity: false,
            strings: None,
            disasm: None,
            disasm_function: None,
            disasm_by_name: false,
            disasm_whole_function: false,
            raw_pcode: None,
            raw_pcode_max_bytes: 4096,
            raw_pcode_instruction_limit: 512,
            raw_pcode_continue_past_indirect: false,
            raw_pcode_optimize: false,
            pcode_stages: None,
            pcode_stages_max_bytes: 0x4000,
            pcode_stages_instruction_limit: 512,
            pcode_stages_strict_indirect_stop: false,
            nir_stats: None,
            nir_stats_max_bytes: 0x4000,
            nir_stats_instruction_limit: 512,
            nir_stats_strict_indirect_stop: false,
            pcode_topology: None,
            pcode_topology_max_bytes: 0x4000,
            pcode_topology_instruction_limit: 512,
            pcode_topology_strict_indirect_stop: false,
            count: 20,
            output_language: fission_decompiler::OutputLanguage::C,
            prehir: false,
            output: None,
            json: false,
            verbose: false,
            no_header: false,
            project: false,
            strings_xrefs: false,
            strings_context: false,
            strings_contains: None,
            strings_sections: Vec::new(),
            hex_addr: None,
            function_name: None,
            search: None,
            patch: None,
            arch: None,
            member: None,
            hex_count: 256,
            ghidra_compat: false,
            no_warnings: false,
            no_stats: false,
            benchmark: false,
            decomp_all: false,
            decomp_limit: None,
            decomp_jobs: None,
            include_nonuser_functions: false,
            timeout_ms: None,
            work_limits: Vec::new(),
            preview_candidate_inventory: false,
            preview_candidate_limit: None,
            preview_candidate_scan_batch: false,
            addresses_file: None,
            functions_limit: None,
            chunk_size: None,
            output_jsonl: None,
            summary_json: None,
            resume_from: None,
            quiet_batch_errors: false,
            emit_function_facts_inventory: false,
            emit_program_metadata: false,
            reconstruction: false,
            xrefs_cmd: false,
            xref_no_disassembly: false,
            xref_pcode: false,
            xref_function: None,
            xref_to: None,
            info_xrefs: false,
            debug_decomp: false,
            debug_decomp_bundle: None,
            callgraph_cmd: false,
            callgraph_function: None,
            identify_cmd: false,
            identify_function: None,
            lookup: None,
            leads: None,
            similar_cmd: false,
            similar_function: None,
            similar_top_k: 5,
            similar_index: None,
            similar_update_index: None,
            language_override: None,
            library_paths: Vec::new(),
            raw_base: None,
            raw_entry: None,
            analysis_db: None,
            no_analysis_db: false,
            no_unpack: false,
        }
    }
}

impl OneShotArgs {
    pub(super) fn with_binary(binary: PathBuf) -> Self {
        Self {
            binary,
            ..Self::default()
        }
    }
}
