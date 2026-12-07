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

pub(super) fn language_aliases_for(processor: &str) -> Vec<String> {
    let manifest_path = ghidra_language_manifest_path();
    if !fission_core::resource_fs::exists(&manifest_path) {
        return Vec::new();
    }
    let Ok(contents) = fission_core::resource_fs::read_to_string(&manifest_path) else {
        return Vec::new();
    };
    let Ok(manifest) = serde_json::from_str::<GhidraLanguageManifest>(&contents) else {
        return Vec::new();
    };
    let mut aliases = BTreeSet::new();
    for entry in manifest
        .entries
        .into_iter()
        .filter(|entry| entry.processor == processor)
    {
        aliases.extend(entry.language_aliases);
    }
    aliases.into_iter().collect()
}

pub(super) fn canonical_processor_name(name: &str) -> Option<String> {
    let manifest_path = ghidra_language_manifest_path();
    let contents = fission_core::resource_fs::read_to_string(manifest_path).ok()?;
    let manifest = serde_json::from_str::<GhidraLanguageManifest>(&contents).ok()?;
    canonical_processor_in(&manifest.entries, name)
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
