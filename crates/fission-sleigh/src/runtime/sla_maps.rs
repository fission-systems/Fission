//! Parsed `.sla` register/userop tables and the intrinsic registry built from them.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use anyhow::{Context, Result};
use fission_core::architecture::BinaryLoadSpec;

use super::{build_default_intrinsic_registry, frontend};

/// The tables the emulator/lifter read out of a packaged `.sla`.
pub struct SlaRuntimeMaps {
    registers: HashMap<String, (u64, u64, u32)>,
    userops: BTreeMap<u32, String>,
    pub(super) spec_version: String,
}

impl SlaRuntimeMaps {
    /// Register name → `(space_index, offset, size)`.
    pub fn registers(&self) -> &HashMap<String, (u64, u64, u32)> {
        &self.registers
    }

    /// Sleigh USEROP id → name table.
    pub fn userops(&self) -> &BTreeMap<u32, String> {
        &self.userops
    }

    /// Deterministic version fingerprint of the backing `.sla` bytes.
    pub fn spec_version(&self) -> &str {
        &self.spec_version
    }
}

pub(super) fn compute_sla_spec_version(bytes: &[u8]) -> String {
    // Deterministic 128-bit FNV-1a fingerprint + byte length so any .sla edit
    // produces a distinct version string without external hash dependencies.
    const FNV_OFFSET_BASIS: u128 = 0x6c62272e07bb0142_62b821756295c58d;
    const FNV_PRIME: u128 = 0x0000000001000000_000000000000013b;
    let mut hash = FNV_OFFSET_BASIS;
    for &b in bytes {
        hash ^= u128::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    format!("sla-{hash:032x}-len{}", bytes.len())
}

/// Which `.sla` a cached [`SlaRuntimeMaps`] was parsed from: its resolved
/// path -- so a different resource root is a different entry -- and the
/// checked image itself, by identity. The resolver keeps one image per entry
/// for the process ([`crate::compiler::VerifiedSla`]), and the key holds it,
/// so the address cannot be reused by another image.
#[derive(Clone)]
struct SlaIdentity {
    path: std::path::PathBuf,
    image: std::sync::Arc<[u8]>,
}

impl PartialEq for SlaIdentity {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path && std::sync::Arc::ptr_eq(&self.image, &other.image)
    }
}

impl Eq for SlaIdentity {}

impl std::hash::Hash for SlaIdentity {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.path.hash(state);
        (std::sync::Arc::as_ptr(&self.image) as *const u8 as usize).hash(state);
    }
}

/// Parsed `.sla` tables, per file. Parsing one costs a few hundred
/// milliseconds and every `Emulator::new` asked for two of them, so an
/// emulator took about as long to build as a restored checkpoint takes four
/// orders of magnitude to replace.
///
/// The parse runs with no lock held and outside any `OnceLock` initialiser
/// (the initialiser below only builds an empty map): blocking on work that
/// may reach rayon inside an initialiser has deadlocked here before. Two
/// threads that miss together both parse, and the first insert wins; the
/// results are identical, so which one is kept does not matter.
static SLA_RUNTIME_MAPS: std::sync::OnceLock<
    std::sync::Mutex<HashMap<SlaIdentity, std::sync::Arc<SlaRuntimeMaps>>>,
> = std::sync::OnceLock::new();

/// How many times [`sla_runtime_maps`] parsed a file, for the cache's test.
#[cfg(test)]
pub(super) static SLA_RUNTIME_MAP_PARSES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

fn sla_runtime_maps(load_spec: &BinaryLoadSpec) -> Option<std::sync::Arc<SlaRuntimeMaps>> {
    sla_runtime_maps_logged(load_spec.pair.language_id.as_str())
}

/// [`sla_runtime_maps_for_language`] for the `Option` APIs: a failure is
/// logged (once per language and process) rather than silently reported as
/// "no tables". `None` without a log line means the language has no compiled
/// form at all.
fn sla_runtime_maps_logged(language_id: &str) -> Option<std::sync::Arc<SlaRuntimeMaps>> {
    match sla_runtime_maps_for_language(language_id) {
        Ok(maps) => maps,
        Err(e) => {
            static LOGGED: std::sync::Mutex<BTreeSet<String>> =
                std::sync::Mutex::new(BTreeSet::new());
            if LOGGED
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(language_id.to_string())
            {
                tracing::error!("no SLEIGH register/userop tables for {language_id}: {e:#}");
            }
            None
        }
    }
}

/// The `.sla` tables for `language_id`: `Ok(None)` when no runtime entry
/// matches the language or the entry has no compiled form, an error when one
/// should exist but could not be compiled, read or decoded.
pub(super) fn sla_runtime_maps_for_language(
    language_id: &str,
) -> Result<Option<std::sync::Arc<SlaRuntimeMaps>>> {
    use crate::compiler::{
        packaged_sla_with_stream_for_entry_spec,
        sla::{load_runtime_maps_from_sla_bytes, load_runtime_maps_from_sla_stream},
    };

    let entries = crate::compiler::runtime_entry_specs()?;
    let Some(entry) = entries
        .iter()
        .find(|e| frontend::entry_matches_language_name(e, language_id))
    else {
        return Ok(None);
    };
    let Some((sla, inflated_stream)) = packaged_sla_with_stream_for_entry_spec(&entry.path)
        .with_context(|| format!("resolve the .sla of {}", entry.path.display()))?
    else {
        return Ok(None);
    };
    let identity = SlaIdentity {
        path: sla.path.clone(),
        image: sla.image.clone(),
    };

    let cache = SLA_RUNTIME_MAPS.get_or_init(Default::default);
    if let Some(maps) = cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(&identity)
    {
        return Ok(Some(maps.clone()));
    }

    // Reuse the stream inflated during digest verification when present so the
    // `.sla` is inflated once, and decode only register/userop tables without
    // parsing constructor templates or decision trees.
    let spec_version = compute_sla_spec_version(&sla.image);
    let tables = match inflated_stream {
        Some(stream) => load_runtime_maps_from_sla_stream(&sla.path, &stream),
        None => load_runtime_maps_from_sla_bytes(&sla.path, &sla.image),
    }
    .with_context(|| format!("decode {}", sla.path.display()))?;
    #[cfg(test)]
    SLA_RUNTIME_MAP_PARSES.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let maps = std::sync::Arc::new(SlaRuntimeMaps {
        registers: tables
            .register_map
            .into_iter()
            .map(|(name, varnode)| {
                (
                    name,
                    (varnode.space.index as u64, varnode.offset, varnode.size),
                )
            })
            .collect(),
        userops: tables.userops,
        spec_version,
    });
    Ok(Some(
        cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entry(identity)
            .or_insert(maps)
            .clone(),
    ))
}

/// Extract the register name → (offset, size) map for the given `BinaryLoadSpec`.
///
/// Reads the language's `.sla` (Ghidra's canonical `ELEM_VARNODE_SYM` table, compiled from
/// the spec source; see `packaged_sla_for_entry_spec`) and converts it into the flat register map.
/// The parse is cached per `.sla` file for the life of the process.
///
/// Returns `None` when the language has no compiled form, and also, after
/// logging the error, when its `.sla` could not be compiled, read or decoded;
/// [`try_register_map_for_load_spec`] keeps the two apart.
pub fn register_map_for_load_spec(
    load_spec: &BinaryLoadSpec,
) -> Option<std::collections::HashMap<String, (u64, u64, u32)>> {
    Some(sla_runtime_maps(load_spec)?.registers.clone())
}

/// Shared cached `.sla` register and userop tables for `load_spec`.
///
/// Prefer this over calling [`try_register_map_for_load_spec`] and
/// [`try_userop_map_for_load_spec`] separately: one cache lookup, zero table clones.
pub fn try_sla_runtime_maps_for_load_spec(
    load_spec: &BinaryLoadSpec,
) -> Result<Option<std::sync::Arc<SlaRuntimeMaps>>> {
    sla_runtime_maps_for_language(load_spec.pair.language_id.as_str())
}

/// [`register_map_for_load_spec`] for callers that need the table: `Ok(None)`
/// only when the language has no compiled form, an error when its `.sla`
/// could not be compiled, read or decoded.
pub fn try_register_map_for_load_spec(
    load_spec: &BinaryLoadSpec,
) -> Result<Option<std::collections::HashMap<String, (u64, u64, u32)>>> {
    Ok(
        sla_runtime_maps_for_language(load_spec.pair.language_id.as_str())?
            .map(|maps| maps.registers.clone()),
    )
}

/// [`userop_map_for_load_spec`] for callers that need the table, with the
/// same `Ok(None)` / error split as [`try_register_map_for_load_spec`].
pub fn try_userop_map_for_load_spec(
    load_spec: &BinaryLoadSpec,
) -> Result<Option<std::collections::BTreeMap<u32, String>>> {
    Ok(
        sla_runtime_maps_for_language(load_spec.pair.language_id.as_str())?
            .map(|maps| maps.userops.clone()),
    )
}

/// Extract the Sleigh USEROP id → name table for the given `BinaryLoadSpec`.
///
/// Same SLA discovery path, and the same cached parse, as
/// [`register_map_for_load_spec`]. Used by the emulator so CallOther names
/// (`syscall`, `cpuid`, …) resolve correctly.
pub fn userop_map_for_load_spec(
    load_spec: &BinaryLoadSpec,
) -> Option<std::collections::BTreeMap<u32, String>> {
    Some(sla_runtime_maps(load_spec)?.userops.clone())
}

/// Return the deterministic content version string for the packaged `.sla` backing
/// `load_spec`, used to version-scope typed intrinsic contracts.
pub fn sla_spec_version_for_load_spec(load_spec: &BinaryLoadSpec) -> Option<String> {
    Some(sla_runtime_maps(load_spec)?.spec_version.clone())
}

/// Build the typed, version-scoped [`fission_pcode_ir::IntrinsicRegistry`] from the
/// packaged `.sla` userop table for `load_spec`, for one `backend` and the caller's per-backend
/// capability matrix (only `backend`'s entries are read).
pub fn intrinsic_registry_for_load_spec(
    load_spec: &BinaryLoadSpec,
    backend: fission_pcode_ir::SemanticBackend,
    capabilities: &fission_pcode_ir::BackendIntrinsicCapabilities,
) -> Option<fission_pcode_ir::IntrinsicRegistry> {
    intrinsic_registry_for_language(load_spec.pair.language_id.as_str(), backend, capabilities)
}

/// Same as [`intrinsic_registry_for_load_spec`], keyed by the Ghidra language id alone (the
/// `.sla` is selected by language id only), for callers that carry just the id.
pub fn intrinsic_registry_for_language(
    language_id: &str,
    backend: fission_pcode_ir::SemanticBackend,
    capabilities: &fission_pcode_ir::BackendIntrinsicCapabilities,
) -> Option<fission_pcode_ir::IntrinsicRegistry> {
    let maps = sla_runtime_maps_logged(language_id)?;
    let scope = fission_pcode_ir::IntrinsicScope::new(language_id, maps.spec_version.as_str());
    Some(build_default_intrinsic_registry(
        backend,
        scope,
        &maps.userops,
        capabilities,
    ))
}
