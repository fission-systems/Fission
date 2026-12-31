use super::*;

use anyhow::ensure;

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

/// Per entry path and language id, the language's own `.pspec` when it is not
/// the one its entry is compiled with, `None` when it is the same or the
/// language names none.
///
/// Every frontend built for a language id asks this, and the batch decompiler
/// builds one for each function it lifts. Answering it reads and parses
/// `ghidra_language_manifest.json` twice and the processor's `.ldefs` files,
/// about 6 M instructions a time and 7.7% of a 40-function `decomp --all`
/// before this cache. The answer depends only on those files, which are read
/// once per process like the compiled frontend itself.
static LANGUAGE_VARIANT_SPEC_CACHE: OnceLock<SingleFlightMap<Option<PathBuf>>> = OnceLock::new();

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
        let Some(variant_spec) = Self::cached_language_variant_spec(
            LANGUAGE_VARIANT_SPEC_CACHE.get_or_init(SingleFlightMap::new),
            entry,
            language_id,
            Self::language_variant_spec,
        )?
        else {
            return Ok(compiled);
        };
        let key = format!("{}|{}", entry.entry_id, variant_spec.display());
        LANGUAGE_VARIANT_FRONTEND_CACHE
            .get_or_init(SingleFlightMap::new)
            .get_or_load(&key, || {
                Self::with_default_context(entry, &compiled, &variant_spec)
            })
    }

    /// `compiled` with the default context `variant_spec` gives `entry`.
    fn with_default_context(
        entry: &EntrySpec,
        compiled: &CompiledFrontend,
        variant_spec: &Path,
    ) -> Result<Arc<CompiledFrontend>> {
        let context = crate::compiler::default_context_from_layout_and_pspec(
            &entry.path,
            variant_spec,
            &compiled.language_layout.context_fields,
        )?;
        // The variant's `.pspec` replaces the entry's rather than adding to
        // it: a bit only the entry's sets is not set here.
        Ok(Arc::new(CompiledFrontend {
            default_context: context.context(),
            default_context_known_mask: context.mask(),
            ..compiled.clone()
        }))
    }

    /// [`Self::language_variant_spec`] through `cache`, keyed by entry path
    /// and language id.
    fn cached_language_variant_spec(
        cache: &SingleFlightMap<Option<PathBuf>>,
        entry: &EntrySpec,
        language_id: &str,
        resolve: impl FnOnce(&EntrySpec, &str) -> Result<Option<PathBuf>>,
    ) -> Result<Option<PathBuf>> {
        let key = format!("{}|{language_id}", entry.path.display());
        cache.get_or_load(&key, || resolve(entry, language_id))
    }

    /// `language_id`'s own `.pspec`, when `.ldefs` gives it one that is not
    /// the `.pspec` of `entry` itself.
    fn language_variant_spec(entry: &EntrySpec, language_id: &str) -> Result<Option<PathBuf>> {
        let Some(variant_spec) =
            crate::compiler::processor_spec_for_language_id(&entry.path, language_id)?
        else {
            return Ok(None);
        };
        if crate::compiler::processor_spec_for_entry_spec(&entry.path)?.as_ref()
            == Some(&variant_spec)
        {
            return Ok(None);
        }
        Ok(Some(variant_spec))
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

    /// The entry that serves `language_name`, and the `.ldefs` language id
    /// it names, if it names one.
    fn entry_for_language(language_name: &str) -> Result<(EntrySpec, Option<String>)> {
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
        Ok((entry, language_id))
    }

    pub fn new_for_language(language_name: &str) -> Result<Self> {
        let (entry, language_id) = Self::entry_for_language(language_name)?;
        Self::from_entry(entry, language_name.to_string(), language_id.as_deref())
    }

    /// A frontend for the spec compiled into this binary that does not use the
    /// cached runtime frontend: for what is written down and checked in, such
    /// as generated tables. The `.sla` image it reads may be a cached one,
    /// checked against the digest pinned in the binary. A spec root override
    /// (`FISSION_SLEIGH_SPEC_DIR`, a resource root) is refused.
    pub fn new_uncached(language_name: &str) -> Result<Self> {
        let root = crate::compiler::sleigh_specs_root();
        ensure!(
            fission_sleigh_specs::is_embedded_tree(&root),
            "the SLEIGH spec root is overridden ({}), so it is not this binary's spec",
            root.display()
        );
        let (entry, language_id) = Self::entry_for_language(language_name)?;
        let status = registry::status_for_entry(&entry);
        ensure!(
            status == RuntimeFrontendStatus::ExecutableCandidate,
            "Sleigh runtime entry '{}' is not executable",
            entry.entry_id
        );
        let sources = crate::compiler::frontend_sources(&entry.path)?;
        let mut compiled = Arc::new(super::frontend_artifact::compile(&entry.path, &sources)?);
        if let Some(language_id) = &language_id {
            if let Some(variant_spec) = Self::language_variant_spec(&entry, language_id)? {
                compiled = Self::with_default_context(&entry, &compiled, &variant_spec)?;
            }
        }
        let engine = registry::executable_engine_key_for_entry(&entry);
        Ok(Self {
            language: language_name.to_string(),
            entry,
            status,
            engine,
            compiled: Some(compiled),
        })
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

#[cfg(test)]
mod language_variant_spec_tests {
    use super::{EntrySpec, RuntimeSleighFrontend, SingleFlightMap};
    use std::cell::Cell;
    use std::path::PathBuf;

    fn entry(path: &str) -> EntrySpec {
        EntrySpec {
            arch: "x86".to_string(),
            path: PathBuf::from(path),
            entry_spec: "x86.slaspec".to_string(),
            entry_id: "x86".to_string(),
            language_ids: Vec::new(),
            language_aliases: Vec::new(),
            processor_spec: None,
        }
    }

    /// The lookup reads the manifest and `.ldefs` files; a frontend is built
    /// for every function lifted, so it must run once per entry and
    /// language, not once per frontend. A failure is asked again.
    #[test]
    fn resolves_once_per_entry_and_language_id() {
        let cache = SingleFlightMap::new();
        let resolves = Cell::new(0);
        let resolve = |_: &EntrySpec, id: &str| {
            resolves.set(resolves.get() + 1);
            Ok((id == "x86:LE:16:Real Mode").then(|| PathBuf::from("x86-16-real.pspec")))
        };
        let x86 = entry("languages/x86/x86.slaspec");
        for _ in 0..3 {
            assert_eq!(
                RuntimeSleighFrontend::cached_language_variant_spec(
                    &cache,
                    &x86,
                    "x86:LE:16:Real Mode",
                    resolve,
                )
                .unwrap(),
                Some(PathBuf::from("x86-16-real.pspec"))
            );
            assert_eq!(
                RuntimeSleighFrontend::cached_language_variant_spec(
                    &cache,
                    &x86,
                    "x86:LE:32:default",
                    resolve,
                )
                .unwrap(),
                None
            );
        }
        assert_eq!(resolves.get(), 2);

        // Another entry path is another key.
        let other = entry("other-root/x86/x86.slaspec");
        RuntimeSleighFrontend::cached_language_variant_spec(
            &cache,
            &other,
            "x86:LE:32:default",
            resolve,
        )
        .unwrap();
        assert_eq!(resolves.get(), 3);

        let failed = entry("languages/missing/missing.slaspec");
        assert!(RuntimeSleighFrontend::cached_language_variant_spec(
            &cache,
            &failed,
            "x86:LE:32:default",
            |_, _| Err(anyhow::anyhow!("no ldefs")),
        )
        .is_err());
        assert_eq!(
            RuntimeSleighFrontend::cached_language_variant_spec(
                &cache,
                &failed,
                "x86:LE:32:default",
                resolve,
            )
            .unwrap(),
            None
        );
        assert_eq!(resolves.get(), 4);
    }

    /// The cached answer is the lookup's own answer for every language of
    /// every registered entry, asked twice.
    #[test]
    fn cached_answer_matches_the_lookup_for_registered_languages() {
        let cache = SingleFlightMap::new();
        let mut checked = 0;
        for entry in crate::compiler::runtime_entry_specs()
            .unwrap()
            .iter()
            .filter(|entry| entry.arch == "x86")
        {
            for language_id in &entry.language_ids {
                let direct = RuntimeSleighFrontend::language_variant_spec(entry, language_id);
                for _ in 0..2 {
                    let cached = RuntimeSleighFrontend::cached_language_variant_spec(
                        &cache,
                        entry,
                        language_id,
                        RuntimeSleighFrontend::language_variant_spec,
                    );
                    assert_eq!(
                        cached.as_ref().ok(),
                        direct.as_ref().ok(),
                        "{} {language_id}",
                        entry.entry_id
                    );
                }
                checked += 1;
            }
        }
        // x86 has languages that share one `.slaspec` and differ in `.pspec`
        // (16-bit Real Mode beside 32-bit): the case the lookup exists for.
        assert!(checked >= 2, "checked {checked} x86 languages");
    }
}
