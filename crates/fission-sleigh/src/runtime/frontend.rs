use super::*;

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use std::sync::{Arc, Mutex, OnceLock};

// `Arc`-wrapped so cache hits are a refcount bump instead of a deep clone of
// the whole compiled SLEIGH constructor/subtable/pattern-node graph -- for
// aarch64 in particular that graph is large enough that cloning it under
// an exclusive Mutex on every cache access (previously: every candidate
// frontend lookup, every decode call) was the dominant per-function decomp
// cost under `--all` batch parallelism. See PROJECT.md.
#[derive(Clone)]
struct RuntimeFrontendArtifacts {
    compiled: Option<std::sync::Arc<CompiledFrontend>>,
}

/// A process-wide map in which each key's value is built **once**, however
/// many threads ask for it at the same time.
///
/// The batch decompiler starts one worker per CPU and every worker's first
/// function asks for the same frontend. Looking the key up, releasing the
/// lock, loading and then inserting lets every worker that arrives before the
/// first insert find nothing and load its own copy: N reads and N
/// deserializations of a ~46 MB AArch64 frontend, with N set by thread
/// scheduling rather than by the input. Here a key's slot is created under the
/// map lock and the load runs under the slot's lock, so a late arrival waits
/// for the first loader and reuses its result. A failed load leaves the slot
/// empty, so the next caller retries, as before.
struct SingleFlightMap<V> {
    slots: Mutex<HashMap<String, Arc<Mutex<Option<V>>>>>,
}

impl<V: Clone> SingleFlightMap<V> {
    fn new() -> Self {
        Self {
            slots: Mutex::new(HashMap::new()),
        }
    }

    fn get_or_load(&self, key: &str, load: impl FnOnce() -> Result<V>) -> Result<V> {
        let slot = Arc::clone(
            self.slots
                .lock()
                .expect("runtime artifact cache poisoned")
                .entry(key.to_string())
                .or_default(),
        );
        // Not the map lock: loading one entry must not block lookups of others.
        let mut value = slot.lock().expect("runtime artifact slot poisoned");
        if let Some(value) = value.as_ref() {
            return Ok(value.clone());
        }
        let loaded = load()?;
        *value = Some(loaded.clone());
        Ok(loaded)
    }
}

static RUNTIME_FRONTEND_ARTIFACT_CACHE: OnceLock<SingleFlightMap<RuntimeFrontendArtifacts>> =
    OnceLock::new();

/// Frontends of language variants whose default context is not their entry's,
/// keyed by entry id and processor spec.
static LANGUAGE_VARIANT_FRONTEND_CACHE: OnceLock<SingleFlightMap<Arc<CompiledFrontend>>> =
    OnceLock::new();

pub(super) fn entry_matches_language_name(entry: &EntrySpec, language_name: &str) -> bool {
    entry.entry_id == language_name
        || entry.entry_spec == format!("{language_name}.slaspec")
        || entry.entry_id.eq_ignore_ascii_case(language_name)
        || entry.arch.eq_ignore_ascii_case(language_name)
        || entry
            .language_ids
            .iter()
            .any(|id| id == language_name || id.eq_ignore_ascii_case(language_name))
        || entry
            .language_aliases
            .iter()
            .any(|alias| alias == language_name || alias.eq_ignore_ascii_case(language_name))
}

impl RuntimeSleighFrontend {
    /// `language_id` is the `.ldefs` language the caller asked for, when it
    /// is one of `entry`'s: languages that share an entry's `.slaspec` differ
    /// in their `.pspec`, and with it in the context an instruction starts
    /// decoding with (x86 Real Mode is 16-bit; the entry's own is 32-bit).
    pub(super) fn from_entry(
        entry: EntrySpec,
        language: String,
        language_id: Option<&str>,
    ) -> Result<Self> {
        let status = registry::status_for_entry(&entry);
        let engine = registry::executable_engine_key_for_entry(&entry);
        let artifacts = Self::runtime_artifacts_for_entry(&entry, status)?;
        let compiled = match (artifacts.compiled, language_id) {
            (Some(compiled), Some(language_id)) => Some(Self::language_variant_frontend(
                &entry,
                compiled,
                language_id,
            )?),
            (compiled, _) => compiled,
        };

        Ok(Self {
            language,
            entry,
            status,
            engine,
            compiled,
        })
    }

    /// `compiled` with the default context of `language_id`'s own `.pspec`,
    /// when that is not the `.pspec` `compiled` was built with; `compiled`
    /// itself otherwise.
    fn language_variant_frontend(
        entry: &EntrySpec,
        compiled: Arc<CompiledFrontend>,
        language_id: &str,
    ) -> Result<Arc<CompiledFrontend>> {
        let Some(variant_spec) =
            crate::compiler::processor_spec_for_language_id(&entry.path, language_id)?
        else {
            return Ok(compiled);
        };
        if crate::compiler::processor_spec_for_entry_spec(&entry.path)?.as_ref()
            == Some(&variant_spec)
        {
            return Ok(compiled);
        }
        let key = format!("{}|{}", entry.entry_id, variant_spec.display());
        LANGUAGE_VARIANT_FRONTEND_CACHE
            .get_or_init(SingleFlightMap::new)
            .get_or_load(&key, || {
                let context = crate::compiler::default_context_from_layout_and_pspec(
                    &entry.path,
                    &variant_spec,
                    &compiled.language_layout.context_fields,
                )?;
                // The variant's `.pspec` replaces the entry's rather than
                // adding to it: a bit only the entry's sets is not set here.
                Ok(Arc::new(CompiledFrontend {
                    default_context: context.context(),
                    default_context_known_mask: context.mask(),
                    ..(*compiled).clone()
                }))
            })
    }

    fn runtime_artifacts_for_entry(
        entry: &EntrySpec,
        status: RuntimeFrontendStatus,
    ) -> Result<RuntimeFrontendArtifacts> {
        RUNTIME_FRONTEND_ARTIFACT_CACHE
            .get_or_init(SingleFlightMap::new)
            .get_or_load(&entry.entry_id, || {
                Self::load_runtime_artifacts_for_entry(entry, status)
            })
    }

    fn load_runtime_artifacts_for_entry(
        entry: &EntrySpec,
        status: RuntimeFrontendStatus,
    ) -> Result<RuntimeFrontendArtifacts> {
        let compiled = if status == RuntimeFrontendStatus::ExecutableCandidate {
            Some(std::sync::Arc::new(
                super::frontend_artifact::load_or_build(&entry.path)?,
            ))
        } else {
            None
        };

        Ok(RuntimeFrontendArtifacts { compiled })
    }

    fn exact_entry_for_id(entry_id: &str) -> Result<EntrySpec> {
        crate::compiler::runtime_entry_specs()?
            .iter()
            .find(|entry| entry.entry_id == entry_id)
            .cloned()
            .ok_or_else(|| anyhow!("Sleigh runtime entry '{entry_id}' is not registered"))
    }

    pub fn spec_dir() -> PathBuf {
        crate::compiler::sleigh_languages_root()
    }

    pub fn find_spec_path_for(language_name: &str) -> Option<PathBuf> {
        crate::compiler::runtime_entry_specs()
            .ok()?
            .iter()
            .find(|entry| entry_matches_language_name(entry, language_name))
            .map(|entry| entry.path.clone())
    }

    pub fn spec_path_for(language_name: &str) -> PathBuf {
        Self::find_spec_path_for(language_name)
            .unwrap_or_else(|| Self::spec_dir().join(format!("{}.slaspec", language_name)))
    }

    pub fn new_for_language(language_name: &str) -> Result<Self> {
        let entry = crate::compiler::runtime_entry_specs()?
            .iter()
            .find(|entry| entry_matches_language_name(entry, language_name))
            .cloned()
            .ok_or_else(|| {
                anyhow!("Sleigh runtime frontend not registered for '{language_name}'")
            })?;
        let language_id = entry
            .language_ids
            .iter()
            .find(|id| id.eq_ignore_ascii_case(language_name))
            .cloned();
        Self::from_entry(entry, language_name.to_string(), language_id.as_deref())
    }

    pub fn new_for_load_spec(load_spec: &BinaryLoadSpec) -> Result<Self> {
        let registry = CompiledRuntimeRegistry::discover()?;
        let selection = registry.resolve_from_load_spec(load_spec)?;
        let entry = Self::exact_entry_for_id(&selection.entry_id)?;
        Self::from_entry(entry, selection.entry_id, Some(&selection.language_id))
    }

    pub fn new_candidate_frontends_for_load_spec(load_spec: &BinaryLoadSpec) -> Result<Vec<Self>> {
        let registry = CompiledRuntimeRegistry::discover()?;
        let entry_ids = registry.executable_sibling_entry_ids_for_load_spec(load_spec)?;
        entry_ids
            .into_iter()
            .map(|entry_id| {
                let entry = Self::exact_entry_for_id(&entry_id)?;
                let language_id = entry
                    .language_ids
                    .iter()
                    .find(|id| id.eq_ignore_ascii_case(load_spec.pair.language_id.as_str()))
                    .cloned();
                Self::from_entry(entry, entry_id, language_id.as_deref())
            })
            .collect()
    }

    pub fn new(spec_path: &Path) -> Result<Self> {
        let language = spec_path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .ok_or_else(|| anyhow!("Invalid Sleigh spec path: {}", spec_path.display()))?;
        Self::new_for_language(language)
    }

    pub fn language(&self) -> &str {
        &self.language
    }

    pub fn entry(&self) -> &EntrySpec {
        &self.entry
    }

    pub fn status(&self) -> RuntimeFrontendStatus {
        self.status
    }

    pub fn compiled_frontend(&self) -> Option<&CompiledFrontend> {
        self.compiled.as_deref()
    }

    pub fn flowing_context_masks(&self) -> &[u32] {
        self.compiled
            .as_deref()
            .map(|c| c.sla_context_flow_mask.as_slice())
            .unwrap_or(&[])
    }

    pub fn compile_language_runtime(&self) -> Result<LanguageRuntime> {
        LanguageRuntime::compile(&self.entry)
    }

    pub fn runtime_attempt_report(&self) -> Result<RuntimeAttemptReport> {
        Ok(self.compile_language_runtime()?.attempt_report())
    }
}

#[cfg(test)]
mod single_flight_tests {
    use super::SingleFlightMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};

    /// Many threads that all miss at once must run the loader once. Every
    /// thread waits at the barrier first and the loader sleeps, so under the
    /// old look-up / unlock / load / insert order each of them is inside the
    /// loader before the first insert and the count equals the thread count.
    #[test]
    fn concurrent_first_requests_load_once() {
        const THREADS: usize = 16;
        let map = Arc::new(SingleFlightMap::<usize>::new());
        let loads = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(Barrier::new(THREADS));
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let (map, loads, barrier) = (map.clone(), loads.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    map.get_or_load("AARCH64", || {
                        loads.fetch_add(1, Ordering::SeqCst);
                        std::thread::sleep(std::time::Duration::from_millis(50));
                        Ok(7)
                    })
                    .unwrap()
                })
            })
            .collect();
        for handle in handles {
            assert_eq!(handle.join().unwrap(), 7);
        }
        assert_eq!(loads.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn different_keys_load_independently() {
        let map = SingleFlightMap::<&'static str>::new();
        assert_eq!(map.get_or_load("a", || Ok("a")).unwrap(), "a");
        assert_eq!(map.get_or_load("b", || Ok("b")).unwrap(), "b");
        assert_eq!(map.get_or_load("a", || Ok("changed")).unwrap(), "a");
    }

    #[test]
    fn a_failed_load_is_retried_not_cached() {
        let map = SingleFlightMap::<u8>::new();
        assert!(map
            .get_or_load("k", || Err(anyhow::anyhow!("boom")))
            .is_err());
        assert_eq!(map.get_or_load("k", || Ok(1)).unwrap(), 1);
    }
}
