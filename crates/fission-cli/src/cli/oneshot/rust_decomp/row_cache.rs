//! Rows `decomp` rendered in an earlier run.
//!
//! A row of `decomp` output is a function of the loaded program, the user's
//! sidecar beside it, the flags that shape a render, and the function it is
//! for. A row that is an answer about the function is kept under a key built
//! from exactly those, in the text it was printed in, and the next run that
//! asks the same question prints that text without rendering anything
//! (`docs/ANALYSIS_CACHE.md`).
//!
//! # Where a row is kept
//!
//! A request for one function, or a few, keeps each row in an entry of its
//! own. A request for many keeps its rows together in one file, written as
//! they are rendered: opening thousands of entries costs more than anything
//! else a run that renders nothing does. Either kind of request reads both.
//!
//! # What is never kept
//!
//! * A row the wall-clock watchdog or the batch runner decided: it says how
//!   this run went, not what the function is.
//! * A row whose render panicked, and every row finished after the first
//!   panic in the process: state shared between renders may not be whole.
//! * Anything in a run that asks for timings (`--benchmark`) or the debug
//!   bundle: a stored row carries neither.

use std::ops::Range;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Once};

use fission_core::analysis_cache::{Decoder, Digest, Encoder, Fingerprinter, Pack, Payload, Store};
use fission_loader::loader::{FunctionInfo, LoadedBinary};
use fission_static::analysis::decomp::facts::{FactStore, UserSidecar};

use super::record::{AbortedRenderKind, CliRustOutcome, RenderConfig};
use super::serialize::{
    StreamingRecordJson, append_pretty_row, pretty_row_range, record_plain_output_in,
};
use super::{FunctionRenderResult, RenderOutcomeKind};

const NAMESPACE: &str = "decomp-rows";
/// Bump when the payload layout below changes.
const VERSION: u32 = 1;
/// A request for at least this many functions keeps its rows together.
const TOGETHER_FROM: usize = 16;

/// How a row is printed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RowForm {
    /// One element of the JSON array, with or without the build statistics.
    Json { no_stats: bool },
    /// The function's text.
    Plain,
}

/// Everything that decides a row besides the function it is for.
pub(super) struct RowRequest<'a> {
    /// The program `decomp` was given. The functions are rendered from a
    /// view of it without the scan-inferred ones, which is a fixed function
    /// of this program, so this program's digest stands for both.
    pub program: &'a LoadedBinary,
    /// Whether the shared facts hold the signature matches of every function.
    pub scan_signature_matches: bool,
    /// Whether the shared facts hold the whole-program call arities.
    pub seed_project_call_arities: bool,
    pub config: RenderConfig,
    pub form: RowForm,
    /// How many functions the request is for. It decides where the rows are
    /// kept and is no part of a row's key: a row is the same row whichever
    /// other rows were asked for with it.
    pub rows: usize,
}

/// The rows of one `decomp` request, in the process-wide analysis cache.
pub(super) struct RowCache {
    store: Arc<Store>,
    /// Digest of the request: everything in a row's key but the function.
    request: Digest,
    /// The sidecar that digest holds.
    sidecar: UserSidecar,
    form: RowForm,
    language: fission_decompiler::OutputLanguage,
    /// How many panics there have been; rows are kept while it reads what
    /// it read when the cache was opened.
    panics: fn() -> usize,
    panics_at_open: usize,
    /// The rows of this request that are kept together.
    together: Pack,
    /// Whether this run keeps its rows there: a request for many functions.
    keeps_together: bool,
    /// Rows such a run read from entries of their own. It moves them in with
    /// the others when it is done, so the next run opens one file.
    apart: Vec<(Digest, Payload)>,
}

impl RowCache {
    /// `None` when no store is on, or when the run asks for output a stored
    /// row does not carry.
    pub(super) fn open(store: Option<Arc<Store>>, request: &RowRequest<'_>) -> Option<Self> {
        let cache = Self::open_watching(store, request, process_panics)?;
        watch_process_panics();
        Some(cache)
    }

    fn open_watching(
        store: Option<Arc<Store>>,
        request: &RowRequest<'_>,
        panics: fn() -> usize,
    ) -> Option<Self> {
        let store = store?;
        // Every field is named: one added later does not compile until it is
        // either part of the key or shown not to shape a row.
        let RenderConfig {
            benchmark,
            ghidra_compat,
            effective_no_warnings,
            debug_decomp,
            debug_decomp_bundle,
            // Read by the debug bundle only.
            requested_address: _,
            // The wall-clock watchdog. A render it stops is never kept, and
            // one it does not stop does not depend on it.
            timeout_ms: _,
            resource_limits,
            prehir,
            output_language,
            shared_translation_unit,
        } = request.config;
        if benchmark || debug_decomp || debug_decomp_bundle {
            return None;
        }
        // The shared facts read it again when they are built, after this
        // (`is_keyed_for`).
        let sidecar = UserSidecar::read(&request.program.path);
        let mut key = store.key(NAMESPACE, VERSION);
        key.digest(&request.program.state_fingerprint())
            .opt_str(sidecar.contents())
            .bool(request.scan_signature_matches)
            .bool(request.seed_project_call_arities)
            .bool(ghidra_compat)
            .bool(effective_no_warnings)
            .bool(prehir)
            .bool(shared_translation_unit)
            .str(output_language.as_str())
            .debug(&resource_limits);
        match request.form {
            RowForm::Json { no_stats } => key.u8(0).bool(no_stats),
            RowForm::Plain => key.u8(1),
        };
        let request_digest = key.finish();
        Some(Self {
            together: Pack::open(&store, NAMESPACE, &request_digest),
            keeps_together: request.rows >= TOGETHER_FROM,
            apart: Vec::new(),
            store,
            request: request_digest,
            sidecar,
            form: request.form,
            language: output_language,
            panics,
            panics_at_open: panics(),
        })
    }

    fn key(&self, func: &FunctionInfo, requested_address: Option<u64>) -> Digest {
        // A function asked for at its own entry is the function asked for
        // without an address (`--all`): the row names another address only
        // when the request did.
        let elsewhere = requested_address.filter(|&requested| requested != func.address);
        let mut key = Fingerprinter::new("fission.decomp-row");
        key.digest(&self.request).debug(func).opt_u64(elsewhere);
        key.finish()
    }

    /// Whether rows rendered from `facts` are answers under this request's
    /// keys. The facts read the sidecar after the key did, and the file may
    /// have changed in between: then nothing this run renders is kept.
    pub(super) fn is_keyed_for(&self, facts: &FactStore) -> bool {
        *facts.user_sidecar() == self.sidecar
    }

    /// The row an earlier run kept for `func`, if a whole one is there.
    pub(super) fn load(
        &mut self,
        func: &FunctionInfo,
        requested_address: Option<u64>,
    ) -> Option<StoredRow> {
        let key = self.key(func, requested_address);
        if let Some(payload) = self.together.load(&key) {
            return StoredRow::decode(payload, self.form);
        }
        let payload = self.store.load(NAMESPACE, &key)?;
        let moves = self.keeps_together.then(|| payload.clone());
        let Some(row) = StoredRow::decode(payload, self.form) else {
            // Not a row: nothing reads it as one later either.
            self.store.remove(NAMESPACE, &key);
            return None;
        };
        if let Some(payload) = moves {
            self.apart.push((key, payload));
        }
        Some(row)
    }

    /// Keep the row of `result`, rendered for `func`, when it is an answer
    /// about the function. Best effort: a row that is not written is
    /// rendered again next time.
    pub(super) fn keep(
        &mut self,
        func: &FunctionInfo,
        requested_address: Option<u64>,
        result: &FunctionRenderResult,
    ) {
        if !is_an_answer(result) || (self.panics)() != self.panics_at_open {
            return;
        }
        let record = &result.record;
        let failed = matches!(
            record.outcome,
            CliRustOutcome::HardError { .. } | CliRustOutcome::WorkerInternalError { .. }
        );
        let mut payload = Encoder::with_capacity(4096);
        payload
            .bool(failed)
            .u64(record.func.address)
            .str(&record.func.name);
        match self.form {
            // Serialized into the payload itself, between the brackets of a
            // one-row list; `StoredRow` reads the row from between them.
            RowForm::Json { no_stats } => {
                let row = StreamingRecordJson {
                    record,
                    requested_address,
                    benchmark: false,
                    no_stats,
                    debug_decomp: None,
                };
                if payload
                    .bytes_with(|list| append_pretty_row(list, &row).map(drop))
                    .is_err()
                {
                    return;
                }
            }
            RowForm::Plain => {
                payload.str(&record_plain_output_in(record, self.language));
            }
        }
        let key = self.key(func, requested_address);
        let payload = payload.finish();
        if self.keeps_together {
            self.together.append(&key, &payload);
        } else {
            self.store.store(NAMESPACE, &key, &payload);
        }
    }

    /// Close the cache once the run has rendered what it had to: a run that
    /// keeps its rows together takes in the ones it found apart.
    pub(super) fn finish(mut self) {
        for (key, payload) in std::mem::take(&mut self.apart) {
            if self.together.append(&key, &payload) {
                self.store.remove(NAMESPACE, &key);
            }
        }
        self.together.finish();
    }
}

/// Whether `result` says something about the function rather than about the
/// run that rendered it.
fn is_an_answer(result: &FunctionRenderResult) -> bool {
    if result.debug_bundle.is_some() {
        return false;
    }
    // A partial function is rendered again each time, so each run reports it.
    if matches!(
        &result.record.outcome,
        CliRustOutcome::Success {
            incomplete_lift: Some(_),
            ..
        }
    ) {
        return false;
    }
    match result.outcome_kind {
        RenderOutcomeKind::Analysis => true,
        // A work budget stops the same input at the same place on any
        // machine; a panic is a defect to report every time it happens.
        RenderOutcomeKind::AnalysisAborted => matches!(
            &result.record.outcome,
            CliRustOutcome::WorkerInternalError {
                kind: AbortedRenderKind::BudgetExhausted(_),
                ..
            }
        ),
        RenderOutcomeKind::Infrastructure(_) => false,
    }
}

/// A row as an earlier run printed it, read straight from its cache entry.
pub(super) struct StoredRow {
    payload: Payload,
    failed: bool,
    address: u64,
    name: Range<usize>,
    text: Range<usize>,
}

impl StoredRow {
    fn decode(payload: Payload, form: RowForm) -> Option<Self> {
        let (failed, address, name_len, text_len, row) = {
            let mut fields = Decoder::new(&payload);
            let failed = fields.bool()?;
            let address = fields.u64()?;
            let name = fields.str()?;
            let text = fields.bytes()?;
            fields.finish()?;
            let row = match form {
                RowForm::Json { .. } => pretty_row_range(text)?,
                // Pushed into the output string, so it has to be text.
                RowForm::Plain => {
                    std::str::from_utf8(text).ok()?;
                    0..text.len()
                }
            };
            (failed, address, name.len(), text.len(), row)
        };
        // The text is the last field, behind its own eight-byte length; the
        // name is the field before it.
        let text_start = payload.len() - text_len;
        let name_end = text_start - std::mem::size_of::<u64>();
        Some(Self {
            failed,
            address,
            name: name_end - name_len..name_end,
            text: text_start + row.start..text_start + row.end,
            payload,
        })
    }

    /// Whether the row reports that the function failed to decompile.
    pub(super) fn failed(&self) -> bool {
        self.failed
    }

    /// The function's entry address.
    pub(super) fn address(&self) -> u64 {
        self.address
    }

    /// The name the function was rendered under.
    pub(super) fn name(&self) -> &str {
        std::str::from_utf8(&self.payload[self.name.clone()]).unwrap_or_default()
    }

    /// The row's text, as it was printed.
    pub(super) fn text(&self) -> &[u8] {
        &self.payload[self.text.clone()]
    }

    /// [`Self::text`] of a plain row.
    pub(super) fn plain_text(&self) -> &str {
        std::str::from_utf8(self.text()).unwrap_or_default()
    }
}

static PROCESS_PANICS: AtomicUsize = AtomicUsize::new(0);

/// Count the panics of this process from here on, in front of whatever hook
/// is installed. A render's panic is caught and reported as that function's
/// failure, but what it left half-done in state other renders share is not
/// known, so nothing finished after it is kept.
fn watch_process_panics() {
    static WATCH: Once = Once::new();
    WATCH.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            PROCESS_PANICS.fetch_add(1, Ordering::Relaxed);
            previous(info);
        }));
    });
}

fn process_panics() -> usize {
    PROCESS_PANICS.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::oneshot::rust_decomp::record::{
        CliRustDecompileRecord, InfrastructureFailureKind,
    };
    use crate::cli::oneshot::rust_decomp::serialize::{PrettyRowsWriter, record_plain_output_in};
    use fission_core::work_budget::{BudgetExhausted, WorkStage};
    use fission_decompiler::OutputLanguage;
    use fission_loader::loader::{BinaryLoadSpec, DataBuffer, LoadedBinaryBuilder, SectionInfo};
    use std::cell::Cell;

    thread_local! {
        /// The panics a test says there have been: the process's own count
        /// moves whenever any other test in the process panics.
        static TEST_PANICS: Cell<usize> = const { Cell::new(0) };
    }

    fn test_panics() -> usize {
        TEST_PANICS.with(Cell::get)
    }

    fn program(code_byte: u8) -> LoadedBinary {
        program_at("row-cache.elf".to_string(), code_byte)
    }

    fn program_at(path: String, code_byte: u8) -> LoadedBinary {
        LoadedBinaryBuilder::new(path, DataBuffer::Heap(vec![code_byte; 0x20]))
            .format("ELF")
            .load_spec(BinaryLoadSpec::new(
                "ELF",
                0x1000,
                "x86:LE:64:default",
                "gcc",
                "synthetic-test",
            ))
            .entry_point(0x1000)
            .image_base(0x1000)
            .is_64bit(true)
            .add_section(SectionInfo {
                name: ".text".to_string(),
                virtual_address: 0x1000,
                virtual_size: 0x20,
                file_offset: 0,
                file_size: 0x20,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .add_functions([function("first", 0x1000), function("second", 0x1010)])
            .build()
            .expect("synthetic program builds")
    }

    fn function(name: &str, address: u64) -> FunctionInfo {
        FunctionInfo {
            name: name.to_string(),
            address,
            size: 0x10,
            ..Default::default()
        }
    }

    fn config() -> RenderConfig {
        RenderConfig {
            benchmark: false,
            ghidra_compat: false,
            effective_no_warnings: false,
            debug_decomp: false,
            debug_decomp_bundle: false,
            requested_address: None,
            timeout_ms: Some(1000),
            resource_limits: Default::default(),
            prehir: false,
            output_language: OutputLanguage::C,
            shared_translation_unit: false,
        }
    }

    fn request(program: &LoadedBinary, form: RowForm) -> RowRequest<'_> {
        RowRequest {
            program,
            scan_signature_matches: false,
            seed_project_call_arities: false,
            config: config(),
            form,
            rows: 1,
        }
    }

    fn open(store: &Arc<Store>, request: &RowRequest<'_>) -> Option<RowCache> {
        RowCache::open_watching(Some(Arc::clone(store)), request, test_panics)
    }

    fn store() -> (fission_util::tempdir::TempDir, Arc<Store>) {
        let dir = fission_util::tempdir::tempdir().expect("temp dir");
        let mut ambient = Fingerprinter::new("row-cache-test");
        ambient.str("ambient");
        let store = Arc::new(Store::new(dir.path().join("cache"), ambient.finish()));
        (dir, store)
    }

    fn success(code: &str, code_prehir: Option<&str>) -> CliRustOutcome {
        CliRustOutcome::Success {
            code: code.to_string(),
            code_prehir: code_prehir.map(str::to_string),
            fell_back: false,
            fallback_reason: None,
            build_stats: Some(Default::default()),
            hint_stats: None,
            knowledge_provenance: Vec::new(),
            decomp_sec: 0.25,
            variables: Vec::new(),
            return_type: Some("int".to_string()),
            line_mappings: Vec::new(),
            globals: Vec::new(),
            frame: Vec::new(),
            declared_callees: vec!["callee".to_string()],
            code_language: OutputLanguage::C,
            incomplete_lift: None,
        }
    }

    fn budget_exhausted() -> CliRustOutcome {
        CliRustOutcome::WorkerInternalError {
            kind: AbortedRenderKind::BudgetExhausted(BudgetExhausted {
                stage: WorkStage::Normalize,
                limit: 7,
            }),
            message: "work budget exhausted".to_string(),
            assembly_fallback_code: Some("// asm\nret".to_string()),
        }
    }

    fn aborted(kind: AbortedRenderKind) -> CliRustOutcome {
        CliRustOutcome::WorkerInternalError {
            kind,
            message: "the run stopped the render".to_string(),
            assembly_fallback_code: None,
        }
    }

    /// A result as the batch runner hands it over: classified from its
    /// outcome, not yet stamped with the requested address.
    fn result(func: &FunctionInfo, outcome: CliRustOutcome) -> FunctionRenderResult {
        super::super::record_into_function_render_result(
            CliRustDecompileRecord {
                func: func.clone(),
                requested_address: None,
                outcome,
            },
            None,
            false,
        )
    }

    /// The row's text as a run without a cache prints it.
    fn printed(
        result: &FunctionRenderResult,
        requested_address: Option<u64>,
        form: RowForm,
        language: OutputLanguage,
    ) -> Vec<u8> {
        match form {
            RowForm::Plain => record_plain_output_in(&result.record, language)
                .into_owned()
                .into_bytes(),
            RowForm::Json { no_stats } => {
                let mut record = CliRustDecompileRecord {
                    func: result.record.func.clone(),
                    requested_address,
                    outcome: clone_outcome(&result.record.outcome),
                };
                record.requested_address = requested_address;
                let list = serde_json::to_vec_pretty(&[StreamingRecordJson {
                    record: &record,
                    requested_address: None,
                    benchmark: false,
                    no_stats,
                    debug_decomp: None,
                }])
                .expect("serialize");
                list[2..list.len() - 2].to_vec()
            }
        }
    }

    fn clone_outcome(outcome: &CliRustOutcome) -> CliRustOutcome {
        match outcome {
            CliRustOutcome::Success {
                code, code_prehir, ..
            } => success(code, code_prehir.as_deref()),
            CliRustOutcome::AssemblyFallback {
                fallback_code,
                original_error,
                decomp_sec,
            } => CliRustOutcome::AssemblyFallback {
                fallback_code: fallback_code.clone(),
                original_error: original_error.clone(),
                decomp_sec: *decomp_sec,
            },
            CliRustOutcome::HardError {
                error_text,
                decomp_sec,
            } => CliRustOutcome::HardError {
                error_text: error_text.clone(),
                decomp_sec: *decomp_sec,
            },
            CliRustOutcome::WorkerInternalError {
                kind,
                message,
                assembly_fallback_code,
            } => CliRustOutcome::WorkerInternalError {
                kind: *kind,
                message: message.clone(),
                assembly_fallback_code: assembly_fallback_code.clone(),
            },
        }
    }

    /// A kept row comes back as the text, name, address and verdict a run
    /// without a cache gives the same row, in every form a row is printed in
    /// and for every outcome that is an answer about the function.
    #[test]
    fn a_kept_row_reads_back_as_the_row_that_was_printed() {
        let program = program(0x90);
        let func = function("first", 0x1000);
        let outcomes: Vec<(fn() -> CliRustOutcome, bool)> = vec![
            (
                || success("int first(void)\n{\n    return 1;\n}\n", None),
                false,
            ),
            (|| success("int first(void) {}\n", Some("goto L1;")), false),
            (
                || CliRustOutcome::AssemblyFallback {
                    fallback_code: "// fell back\nmov eax, 1".to_string(),
                    original_error: "unsupported".to_string(),
                    decomp_sec: 0.5,
                },
                false,
            ),
            (
                || CliRustOutcome::HardError {
                    error_text: "no bytes at \"0x1000\"".to_string(),
                    decomp_sec: 0.125,
                },
                true,
            ),
            (budget_exhausted, true),
        ];
        let forms = [
            (RowForm::Json { no_stats: false }, OutputLanguage::C),
            (RowForm::Json { no_stats: true }, OutputLanguage::C),
            (RowForm::Plain, OutputLanguage::C),
            (RowForm::Plain, OutputLanguage::Python),
        ];
        for (form, language) in forms {
            for (outcome, failed) in &outcomes {
                for requested_address in [None, Some(0x1000), Some(0x1004)] {
                    let (_dir, store) = store();
                    let mut request = request(&program, form);
                    request.config.output_language = language;
                    let mut cache = open(&store, &request).expect("a cache for this request");
                    assert!(cache.load(&func, requested_address).is_none());

                    let rendered = result(&func, outcome());
                    cache.keep(&func, requested_address, &rendered);
                    let row = cache
                        .load(&func, requested_address)
                        .expect("the row that was just kept");
                    assert_eq!(
                        String::from_utf8_lossy(row.text()),
                        String::from_utf8_lossy(&printed(
                            &rendered,
                            requested_address,
                            form,
                            language
                        )),
                        "{form:?} {language:?} {requested_address:?}"
                    );
                    assert_eq!(row.name(), "first");
                    assert_eq!(row.address(), 0x1000);
                    assert_eq!(row.failed(), *failed);
                    if form == RowForm::Plain {
                        assert_eq!(row.plain_text().as_bytes(), row.text());
                    }
                }
            }
        }
    }

    /// Kept rows and rows serialized in place print one list: the bytes of
    /// the list a run without a cache serializes in one piece.
    #[test]
    fn kept_and_fresh_rows_print_the_list_a_run_without_a_cache_prints() {
        let program = program(0x90);
        let (_dir, store) = store();
        let form = RowForm::Json { no_stats: false };
        let mut cache = open(&store, &request(&program, form)).expect("cache");
        let first = function("first", 0x1000);
        let second = function("second", 0x1010);
        let first_result = result(&first, success("int first(void) {}\n", None));
        let second_result = result(&second, budget_exhausted());
        cache.keep(&first, Some(0x1002), &first_result);
        let kept = cache.load(&first, Some(0x1002)).expect("kept row");

        let mut mixed = Vec::new();
        let mut writer = PrettyRowsWriter::new(&mut mixed).expect("open");
        writer.text(kept.text()).expect("kept row");
        writer
            .row(&StreamingRecordJson {
                record: &second_result.record,
                requested_address: None,
                benchmark: false,
                no_stats: false,
                debug_decomp: None,
            })
            .expect("fresh row");
        writer.finish().expect("close");

        let mut stamped = result(&first, success("int first(void) {}\n", None));
        stamped.record.requested_address = Some(0x1002);
        let whole = serde_json::to_vec_pretty(&[
            StreamingRecordJson {
                record: &stamped.record,
                requested_address: None,
                benchmark: false,
                no_stats: false,
                debug_decomp: None,
            },
            StreamingRecordJson {
                record: &second_result.record,
                requested_address: None,
                benchmark: false,
                no_stats: false,
                debug_decomp: None,
            },
        ])
        .expect("serialize");
        assert_eq!(
            String::from_utf8(mixed).unwrap(),
            String::from_utf8(whole).unwrap()
        );
    }

    #[test]
    fn rows_rendered_with_another_sidecar_are_not_those_of_the_request() {
        let dir = fission_util::tempdir::tempdir().expect("temp dir");
        let path = dir.path().join("program.elf");
        let program = program_at(path.to_string_lossy().into_owned(), 0x90);
        let (_dir, store) = store();
        let form = RowForm::Plain;
        let before = open(&store, &request(&program, form)).expect("cache");
        assert!(before.is_keyed_for(&FactStore::from_binary_without_signature_matches(&program)));

        // Written between the key and the facts.
        std::fs::write(dir.path().join("program.fission.json"), "{}").expect("sidecar");
        assert!(!before.is_keyed_for(&FactStore::from_binary_without_signature_matches(&program)));
        let after = open(&store, &request(&program, form)).expect("cache");
        assert!(after.is_keyed_for(&FactStore::from_binary_without_signature_matches(&program)));
        assert_ne!(after.request, before.request);
    }

    /// A row is found again only by the request it was kept for: another
    /// program, function, requested address, flag or form asks a different
    /// question.
    #[test]
    fn a_row_is_read_back_for_the_request_it_was_kept_for_only() {
        let program_a = program(0x90);
        let program_b = program(0xcc);
        let (_dir, store) = store();
        let form = RowForm::Json { no_stats: false };
        let func = function("first", 0x1000);
        let mut kept_for = open(&store, &request(&program_a, form)).expect("cache");
        kept_for.keep(
            &func,
            None,
            &result(&func, success("int first(void) {}\n", None)),
        );
        assert!(kept_for.load(&func, None).is_some());

        // The function and the address it was asked for at.
        assert!(kept_for.load(&function("second", 0x1010), None).is_none());
        assert!(kept_for.load(&function("renamed", 0x1000), None).is_none());
        assert!(
            kept_for
                .load(
                    &FunctionInfo {
                        size: 0x11,
                        ..func.clone()
                    },
                    None
                )
                .is_none()
        );
        assert!(kept_for.load(&func, Some(0x1004)).is_none());
        // Its own entry is not another address: the row is the same row.
        let at_entry = kept_for.load(&func, Some(0x1000)).expect("the same row");
        let unaddressed = kept_for.load(&func, None).expect("the row");
        assert_eq!(at_entry.text(), unaddressed.text());
        assert_eq!(
            at_entry.text(),
            printed(
                &result(&func, success("int first(void) {}\n", None)),
                Some(0x1000),
                form,
                OutputLanguage::C
            )
        );

        // The program.
        let mut other = open(&store, &request(&program_b, form)).expect("cache");
        assert!(other.load(&func, None).is_none());

        // The form and each flag that shapes a row.
        let edits: Vec<(&str, fn(&mut RowRequest<'_>))> = vec![
            ("form", |r| r.form = RowForm::Plain),
            ("no_stats", |r| r.form = RowForm::Json { no_stats: true }),
            ("signature matches", |r| r.scan_signature_matches = true),
            ("call arities", |r| r.seed_project_call_arities = true),
            ("ghidra_compat", |r| r.config.ghidra_compat = true),
            ("no_warnings", |r| r.config.effective_no_warnings = true),
            ("prehir", |r| r.config.prehir = true),
            ("shared translation unit", |r| {
                r.config.shared_translation_unit = true
            }),
            ("language", |r| {
                r.config.output_language = OutputLanguage::Python
            }),
            ("work limits", |r| {
                r.config.resource_limits.structuring_total_work += 1
            }),
        ];
        for (what, edit) in edits {
            let mut edited = request(&program_a, form);
            edit(&mut edited);
            let mut cache = open(&store, &edited).expect("cache");
            assert!(
                cache.load(&func, None).is_none(),
                "{what} is part of the key"
            );
        }

        // What does not shape a row finds it: the watchdog's limit and the
        // address the debug bundle is labelled with.
        let mut same = request(&program_a, form);
        same.config.timeout_ms = None;
        same.config.requested_address = Some(0x1000);
        let mut cache = open(&store, &same).expect("cache");
        assert!(cache.load(&func, None).is_some());
        // Nor does how many functions were asked for with it.
        same.rows = TOGETHER_FROM;
        let mut cache = open(&store, &same).expect("cache");
        assert!(cache.load(&func, None).is_some());
    }

    /// The rows of a request for many functions are in one file, not in an
    /// entry each, and any later request of the same kind reads them there.
    #[test]
    fn rows_of_a_request_for_many_functions_are_kept_together() {
        let program = program(0x90);
        let first = function("first", 0x1000);
        let second = function("second", 0x1010);
        for form in [RowForm::Json { no_stats: true }, RowForm::Plain] {
            let (_dir, store) = store();
            let mut large = request(&program, form);
            large.rows = TOGETHER_FROM;
            let first_result = result(&first, success("int first(void) {}\n", None));
            let second_result = result(&second, budget_exhausted());

            let mut cache = open(&store, &large).expect("cache");
            assert!(cache.load(&first, None).is_none());
            assert!(cache.load(&second, Some(0x1014)).is_none());
            cache.keep(&first, None, &first_result);
            cache.keep(&second, Some(0x1014), &second_result);
            let keys = [cache.key(&first, None), cache.key(&second, Some(0x1014))];
            cache.finish();
            for key in &keys {
                assert_eq!(store.load(NAMESPACE, key), None, "no entry of its own");
            }
            assert_eq!(store.counters().stores, 2);

            let small = request(&program, form);
            for request in [&large, &small] {
                let mut cache = open(&store, request).expect("cache");
                let row = cache.load(&first, None).expect("first row");
                assert_eq!(
                    row.text(),
                    printed(&first_result, None, form, OutputLanguage::C)
                );
                assert!(!row.failed());
                let row = cache.load(&second, Some(0x1014)).expect("second row");
                assert_eq!(
                    row.text(),
                    printed(&second_result, Some(0x1014), form, OutputLanguage::C)
                );
                assert_eq!((row.name(), row.address()), ("second", 0x1010));
                assert!(row.failed());
                // The address it was asked for at is still part of the key.
                assert!(cache.load(&second, None).is_none());
                cache.finish();
            }
            // Reading wrote nothing.
            assert_eq!(store.counters().stores, 2);
        }
    }

    /// A request for many functions takes the rows it finds in entries of
    /// their own in with the rest; a request for a few leaves them.
    #[test]
    fn rows_kept_apart_join_the_others_when_a_large_request_reads_them() {
        let program = program(0x90);
        let (_dir, store) = store();
        let form = RowForm::Plain;
        let first = function("first", 0x1000);
        let second = function("second", 0x1010);
        let small = request(&program, form);
        let mut large = request(&program, form);
        large.rows = TOGETHER_FROM;

        let mut cache = open(&store, &small).expect("cache");
        cache.keep(
            &first,
            None,
            &result(&first, success("int first(void) {}\n", None)),
        );
        let key = cache.key(&first, None);
        cache.finish();
        assert!(store.load(NAMESPACE, &key).is_some());

        // A small request reads it where it is.
        let mut cache = open(&store, &small).expect("cache");
        assert!(cache.load(&first, None).is_some());
        cache.finish();
        assert!(store.load(NAMESPACE, &key).is_some());

        // A large one prints it, renders the other, and leaves both together.
        let mut cache = open(&store, &large).expect("cache");
        let row = cache.load(&first, None).expect("the row kept apart");
        assert_eq!(row.plain_text(), "int first(void) {}\n");
        assert!(cache.load(&second, None).is_none());
        cache.keep(
            &second,
            None,
            &result(&second, success("int second(void) {}\n", None)),
        );
        cache.finish();
        assert_eq!(store.load(NAMESPACE, &key), None, "moved, not copied");

        let mut cache = open(&store, &large).expect("cache");
        let texts: Vec<String> = [&first, &second]
            .into_iter()
            .map(|func| {
                let row = cache.load(func, None).expect("a row kept together");
                row.plain_text().to_string()
            })
            .collect();
        assert_eq!(texts, ["int first(void) {}\n", "int second(void) {}\n"]);
        cache.finish();
    }

    /// A row that reports how the run went is rendered again next time.
    #[test]
    fn a_row_about_the_run_is_not_kept() {
        let program = program(0x90);
        let func = function("first", 0x1000);
        let about_the_run = [
            AbortedRenderKind::AnalysisPanicked,
            AbortedRenderKind::Infrastructure(InfrastructureFailureKind::TimedOut),
            AbortedRenderKind::Infrastructure(InfrastructureFailureKind::Cancelled),
            AbortedRenderKind::Infrastructure(InfrastructureFailureKind::NotStarted),
            AbortedRenderKind::Infrastructure(InfrastructureFailureKind::WorkerUnavailable),
            AbortedRenderKind::Infrastructure(InfrastructureFailureKind::WorkerInternalError),
        ];
        for form in [RowForm::Json { no_stats: false }, RowForm::Plain] {
            let (_dir, store) = store();
            let mut cache = open(&store, &request(&program, form)).expect("cache");
            for kind in about_the_run {
                cache.keep(&func, None, &result(&func, aborted(kind)));
                assert!(cache.load(&func, None).is_none(), "{kind:?}");
            }
            // A row that carries a debug bundle has output the kept text
            // would not.
            let mut with_bundle = result(&func, success("int first(void) {}\n", None));
            with_bundle.debug_bundle = Some(serde_json::json!({"stage": "nir"}));
            cache.keep(&func, None, &with_bundle);
            assert!(cache.load(&func, None).is_none());
            assert_eq!(store.counters().stores, 0);

            // The control: the same cache keeps an answer.
            cache.keep(&func, None, &result(&func, budget_exhausted()));
            assert!(cache.load(&func, None).is_some());
            assert_eq!(store.counters().stores, 1);
        }
    }

    /// Once anything in the process has panicked, rows finished afterwards
    /// are not kept; rows kept before stay readable.
    #[test]
    fn nothing_is_kept_after_a_panic() {
        let program = program(0x90);
        let (_dir, store) = store();
        let first = function("first", 0x1000);
        let second = function("second", 0x1010);
        TEST_PANICS.with(|panics| panics.set(3));
        let mut cache = open(&store, &request(&program, RowForm::Plain)).expect("cache");
        cache.keep(
            &first,
            None,
            &result(&first, success("int first(void) {}\n", None)),
        );
        assert!(cache.load(&first, None).is_some());

        TEST_PANICS.with(|panics| panics.set(4));
        cache.keep(
            &second,
            None,
            &result(&second, success("int second(void) {}\n", None)),
        );
        assert!(cache.load(&second, None).is_none());
        assert!(cache.load(&first, None).is_some());
        assert_eq!(store.counters().stores, 1);
    }

    /// The count a cache opened by `decomp` reads follows the process's
    /// panics, caught ones included.
    #[test]
    fn the_process_count_follows_a_caught_panic() {
        let program = program(0x90);
        let (_dir, store) = store();
        let cache = RowCache::open(Some(store), &request(&program, RowForm::Plain));
        assert!(cache.is_some());
        let before = process_panics();
        let caught = std::panic::catch_unwind(|| panic!("a render fails"));
        assert!(caught.is_err());
        assert!(process_panics() > before);
    }

    /// No cache is opened without a store, nor for a run whose rows carry
    /// timings or the debug bundle.
    #[test]
    fn runs_that_measure_or_debug_open_no_cache() {
        let program = program(0x90);
        let (_dir, store) = store();
        let form = RowForm::Json { no_stats: false };
        assert!(RowCache::open_watching(None, &request(&program, form), test_panics).is_none());
        let edits: [fn(&mut RenderConfig); 3] = [
            |config| config.benchmark = true,
            |config| config.debug_decomp = true,
            |config| config.debug_decomp_bundle = true,
        ];
        for edit in edits {
            let mut request = request(&program, form);
            edit(&mut request.config);
            assert!(open(&store, &request).is_none());
        }
        assert!(open(&store, &request(&program, form)).is_some());
    }

    /// A payload that is not a whole row of the form asked for is a miss.
    #[test]
    fn a_misshapen_entry_is_not_a_row() {
        let program = program(0x90);
        let func = function("first", 0x1000);
        for form in [RowForm::Json { no_stats: false }, RowForm::Plain] {
            let (_dir, store) = store();
            let mut cache = open(&store, &request(&program, form)).expect("cache");
            let key = cache.key(&func, None);
            let mut whole = Encoder::new();
            whole.bool(false).u64(0x1000).str("first");
            match form {
                RowForm::Json { .. } => whole.bytes(b"[\n  {}\n]"),
                RowForm::Plain => whole.str("int first(void) {}\n"),
            };
            let whole = whole.finish();
            assert!(store.store(NAMESPACE, &key, &whole));
            assert!(cache.load(&func, None).is_some(), "the control decodes");

            let mut misshapen: Vec<Vec<u8>> =
                (0..whole.len()).map(|len| whole[..len].to_vec()).collect();
            let mut trailing = whole.clone();
            trailing.push(0);
            misshapen.push(trailing);
            let mut other_text = Encoder::new();
            other_text.bool(false).u64(0x1000).str("first");
            match form {
                // Not a one-row list.
                RowForm::Json { .. } => other_text.bytes(b"{}"),
                // Not text.
                RowForm::Plain => other_text.bytes(&[0xff, 0xfe]),
            };
            misshapen.push(other_text.finish());
            for payload in &misshapen {
                assert!(store.store(NAMESPACE, &key, payload));
                assert!(cache.load(&func, None).is_none(), "{payload:?}");
                assert_eq!(store.load(NAMESPACE, &key), None, "removed");
            }

            // A request for many functions does not take one in with its
            // rows: the row it renders instead is the one read back.
            let mut large = request(&program, form);
            large.rows = TOGETHER_FROM;
            let mut cache = open(&store, &large).expect("cache");
            assert!(store.store(NAMESPACE, &key, &misshapen[1]));
            assert!(cache.load(&func, None).is_none());
            let rendered = result(&func, success("int first(void) {}\n", None));
            cache.keep(&func, None, &rendered);
            cache.finish();
            let mut cache = open(&store, &large).expect("cache");
            let row = cache.load(&func, None).expect("the rendered row");
            assert_eq!(
                row.text(),
                printed(&rendered, None, form, OutputLanguage::C)
            );
        }
    }
}
