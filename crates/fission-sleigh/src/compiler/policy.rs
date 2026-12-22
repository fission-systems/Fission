use super::*;

pub(super) fn runtime_status_for_entry(processor: &str, entry_id: &str) -> Result<String> {
    Ok(if is_executable_candidate_entry(processor, entry_id)? {
        "executable_candidate".to_string()
    } else {
        "registered_compile_only".to_string()
    })
}

/// Whether the entry `processor`/`entry_id` is lifted at runtime
/// ([`fission_sleigh_specs::is_executable_entry`]): not for a processor in
/// `specs/compile-only-processors.txt`, and for an imported processor only
/// for the entries `specs/executable-imported-entries.txt` lists. These are
/// explicit lists on purpose; they must not be derived from
/// `ghidra_language_manifest.json`'s `runtime_status`, which regeneration
/// writes from this function, or one corrupted manifest would promote every
/// variant permanently.
pub(super) fn is_executable_candidate_entry(processor: &str, entry_id: &str) -> Result<bool> {
    Ok(fission_sleigh_specs::is_executable_entry(
        processor, entry_id,
    ))
}

fn cached_manifest_entries(
    manifest_path: &Path,
) -> Option<std::sync::Arc<[GhidraLanguageManifestEntry]>> {
    use std::sync::{Arc, Mutex, OnceLock};

    #[derive(Hash, PartialEq, Eq)]
    struct ManifestKey {
        path: PathBuf,
        len: u64,
        mtime: u128,
    }

    let meta = std::fs::metadata(manifest_path).ok();
    // In-memory VFS manifests have no host metadata; parse directly when absent.
    let key = meta.map(|m| {
        let t = m
            .modified()
            .ok()
            .and_then(|ts| ts.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        ManifestKey {
            path: manifest_path.to_path_buf(),
            len: m.len(),
            mtime: t,
        }
    });

    static CACHE: OnceLock<
        Mutex<std::collections::HashMap<ManifestKey, Arc<[GhidraLanguageManifestEntry]>>>,
    > = OnceLock::new();
    if let Some(ref k) = key {
        if let Ok(guard) = CACHE
            .get_or_init(|| Mutex::new(std::collections::HashMap::new()))
            .lock()
        {
            if let Some(hit) = guard.get(k) {
                return Some(Arc::clone(hit));
            }
        }
    }

    let contents = fission_core::resource_fs::read_to_string(manifest_path).ok()?;
    let manifest = serde_json::from_str::<GhidraLanguageManifest>(&contents).ok()?;
    let entries: Arc<[GhidraLanguageManifestEntry]> = Arc::from(manifest.entries);
    if let Some(k) = key {
        if let Ok(mut guard) = CACHE
            .get_or_init(|| Mutex::new(std::collections::HashMap::new()))
            .lock()
        {
            guard.entry(k).or_insert_with(|| Arc::clone(&entries));
        }
    }
    Some(entries)
}

pub(super) fn language_aliases_for(processor: &str) -> Vec<String> {
    let manifest_path = ghidra_language_manifest_path();
    let Some(entries) = cached_manifest_entries(&manifest_path) else {
        return Vec::new();
    };
    let mut aliases = BTreeSet::new();
    for entry in entries.iter().filter(|entry| entry.processor == processor) {
        aliases.extend(entry.language_aliases.iter().cloned());
    }
    aliases.into_iter().collect()
}

pub(super) fn canonical_processor_name(name: &str) -> Option<String> {
    let manifest_path = ghidra_language_manifest_path();
    let entries = cached_manifest_entries(&manifest_path)?;
    canonical_processor_in(&entries, name)
}

/// The first manifest entry whose processor or alias is `name`, as its processor.
///
/// Callers that already hold the parsed manifest use this instead of
/// [`canonical_processor_name`], which reads and parses the whole file on every
/// call.
pub(super) fn canonical_processor_in(
    entries: &[GhidraLanguageManifestEntry],
    name: &str,
) -> Option<String> {
    entries.iter().find_map(|entry| {
        if entry.processor == name || entry.language_aliases.iter().any(|alias| alias == name) {
            Some(entry.processor.clone())
        } else {
            None
        }
    })
}
