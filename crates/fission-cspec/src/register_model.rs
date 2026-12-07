//! SLA-derived register naming model from checked-in `.slaspec` sources.
//!
//! Ghidra-style "names from SLA, slots from cspec" lookup.

use crate::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use super::SlaRegisterMap;
use super::apply::sleigh_languages_root;
use super::ldefs::global_language_slaspec_index;
use super::slaspec_parse::{ParsedRegister, parse_registers_from_slaspec};
use fission_core::CallingConvention;
use fission_pcode_ir::arch::x86::{
    X86_REG_BASE, unique_x86_register_name, x86_register_space_flag_name,
};
use fission_pcode_ir::pcode::Varnode;
use fission_pcode_ir::space::{
    REGISTER_SPACE_ID, RUST_SLEIGH_ALT_REGISTER_SPACE_ID, RUST_SLEIGH_REGISTER_SPACE_ID,
    UNIQUE_SPACE_ID, is_register_space_id,
};

#[derive(Default)]
struct RegisterModelSlot {
    model: OnceLock<Arc<RegisterModel>>,
    construction: Mutex<()>,
}

impl RegisterModelSlot {
    fn get_or_build(
        &self,
        build: impl FnOnce() -> Option<Arc<RegisterModel>>,
    ) -> Option<Arc<RegisterModel>> {
        if let Some(model) = self.model.get() {
            return Some(Arc::clone(model));
        }
        // Construction only parses source files/builds tables. It neither
        // re-enters this cache nor schedules work on the caller's Rayon pool.
        let _guard = self.construction.lock().ok()?;
        if let Some(model) = self.model.get() {
            return Some(Arc::clone(model));
        }
        // Keep failed lookups retryable, as in the original cache.
        let model = build()?;
        Some(Arc::clone(self.model.get_or_init(|| model)))
    }
}

static REGISTER_MODEL_CACHE: OnceLock<RwLock<HashMap<String, Arc<RegisterModelSlot>>>> =
    OnceLock::new();

fn model_cache() -> &'static RwLock<HashMap<String, Arc<RegisterModelSlot>>> {
    REGISTER_MODEL_CACHE.get_or_init(|| RwLock::new(HashMap::default()))
}

/// SLA register table for one Ghidra `language_id`.
#[derive(Debug, Clone)]
pub struct RegisterModel {
    /// `(offset, size)` → canonical lowercase hardware name.
    by_offset: HashMap<(u64, u32), String>,
    /// `by_offset` grouped by offset, built once alongside it. `name_for`'s
    /// "wider covering register at this offset" fallback used to do
    /// `by_offset.iter().find(...)` -- an O(map size) scan on every miss.
    /// This is `Arc`-cached per language (`register_model_for_language`), so
    /// building the index once here amortizes across every builder that
    /// shares the same cached model, not just one function.
    by_offset_grouped: HashMap<u64, Vec<(u32, String)>>,
    /// Uppercase SLA name → `(offset, size)`.
    name_index: SlaRegisterMap,
    /// Lowercase name → GPR family index (same base offset + slot within define register).
    family_by_name: HashMap<String, usize>,
    /// Family index → representative `(offset, size)` at the widest observed size.
    family_repr: HashMap<usize, (u64, u32)>,
    /// Primary return register offset from the default cspec output (when known).
    return_offset: Option<u64>,
    /// Return target (link register) offset when known from pspec/SLA name.
    return_target_offset: Option<(u64, u32)>,
}

impl RegisterModel {
    /// Return the lowercase register name for `(offset, size)`, falling back to the smallest
    /// covering register at `offset` with width `>= size`.
    pub fn name_for(&self, offset: u64, size: u32) -> Option<&str> {
        self.exact_name_for(offset, size).or_else(|| {
            // Wider covering register (e.g. RAX covers EAX at same offset).
            self.by_offset_grouped
                .get(&offset)
                .and_then(|variants| {
                    variants
                        .iter()
                        .filter(|(sz, _)| *sz >= size)
                        .min_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)))
                })
                .map(|(_, name)| name.as_str())
        })
    }

    /// Return the lowercase register name matching `(offset, size)` exactly.
    pub fn exact_name_for(&self, offset: u64, size: u32) -> Option<&str> {
        self.by_offset.get(&(offset, size)).map(String::as_str)
    }

    /// Return the alias-family index for `name` (case-insensitive), if known.
    pub fn family_index(&self, name: &str) -> Option<usize> {
        self.family_by_name.get(&name.to_ascii_lowercase()).copied()
    }

    /// Return the widest representative `(offset, size)` pair recorded for `family`.
    pub fn family_repr(&self, family: usize) -> Option<(u64, u32)> {
        self.family_repr.get(&family).copied()
    }

    /// Return the configured return-value register offset, if set.
    pub fn return_offset(&self) -> Option<u64> {
        self.return_offset
    }

    /// Return the detected link-register `(offset, size)` pair, if known.
    pub fn return_target_offset(&self) -> Option<(u64, u32)> {
        self.return_target_offset
    }

    /// Clone the name-to-`(offset, size)` register map in SLA map format.
    pub fn to_sla_register_map(&self) -> SlaRegisterMap {
        self.name_index.clone()
    }

    /// Clone the `(offset, size)`-to-name register map.
    pub fn to_offset_map(&self) -> HashMap<(u64, u32), String> {
        self.by_offset.clone()
    }

    /// Look up `(offset, size)` for a register `name`, falling back to uppercase and lowercase.
    pub fn lookup_name(&self, name: &str) -> Option<(u64, u32)> {
        self.name_index
            .get(name)
            .or_else(|| self.name_index.get(&name.to_ascii_uppercase()))
            .or_else(|| self.name_index.get(&name.to_ascii_lowercase()))
            .copied()
    }

    /// Build a [`RegisterModel`] with alias families and link-register detection from parsed
    /// registers.
    pub fn build_from_parsed(parsed: &[ParsedRegister]) -> Self {
        let mut by_offset = HashMap::default();
        let mut name_index = SlaRegisterMap::default();
        let mut family_keys: HashMap<u64, usize> = HashMap::default();
        let mut family_by_name = HashMap::default();
        let mut family_repr: HashMap<usize, (u64, u32)> = HashMap::default();
        let mut next_family = 0usize;

        for reg in parsed {
            let lower = reg.name.clone();
            let upper = reg.name.to_ascii_uppercase();
            by_offset.insert((reg.offset, reg.size), lower.clone());
            name_index.insert(upper, (reg.offset, reg.size));

            let family_key = register_family_key(reg);
            let family_id = *family_keys.entry(family_key).or_insert_with(|| {
                let id = next_family;
                next_family += 1;
                id
            });
            family_by_name.insert(lower.clone(), family_id);
            family_repr
                .entry(family_id)
                .and_modify(|repr| {
                    if reg.size > repr.1 {
                        *repr = (reg.offset, reg.size);
                    }
                })
                .or_insert((reg.offset, reg.size));
        }

        let return_target_offset = detect_return_target(&by_offset);
        add_register_aliases(&mut name_index, &by_offset);
        let by_offset_grouped = group_sla_map_by_offset(&by_offset);

        Self {
            by_offset,
            by_offset_grouped,
            name_index,
            family_by_name,
            family_repr,
            return_offset: None,
            return_target_offset,
        }
    }

    /// Return this model with `return_offset` updated.
    pub fn with_return_offset(mut self, offset: Option<u64>) -> Self {
        self.return_offset = offset;
        self
    }
}

fn register_family_key(reg: &ParsedRegister) -> u64 {
    // AArch64 GPR bank: X/W aliases share one 8-byte slot; W entries are
    // interleaved with `_` placeholders and BE places W in the high half.
    if (0x4000..0x4100).contains(&reg.base_offset) {
        let slot_stride = if reg.size == 4 { 2u64 } else { 1u64 };
        let gpr_index = reg.slot_index as u64 / slot_stride;
        return reg.base_offset.saturating_add(gpr_index.saturating_mul(8));
    }
    reg.offset
}

fn detect_return_target(by_offset: &HashMap<(u64, u32), String>) -> Option<(u64, u32)> {
    const PRIORITY: &[&str] = &["lr", "x30", "ra", "blink", "r31"];
    for target in PRIORITY {
        if let Some(((off, sz), _)) = by_offset
            .iter()
            .filter(|(_, name)| name.eq_ignore_ascii_case(target))
            .max_by(|((off_a, sz_a), _), ((off_b, sz_b), _)| {
                sz_a.cmp(sz_b).then_with(|| off_b.cmp(off_a))
            })
        {
            return Some((*off, *sz));
        }
    }
    None
}

/// Ghidra/cspec register synonyms that share the same `(offset, size)`.
pub(crate) fn add_register_aliases<S: std::hash::BuildHasher>(
    name_index: &mut SlaRegisterMap,
    by_offset: &std::collections::HashMap<(u64, u32), String, S>,
) {
    const SYNONYMS: &[(&str, &str)] = &[("fp", "s8"), ("s8", "fp"), ("zero", "r0"), ("r0", "zero")];
    let mut entries: Vec<((u64, u32), &str)> = by_offset
        .iter()
        .map(|(&(off, sz), name)| ((off, sz), name.as_str()))
        .collect();
    entries.sort_by_key(|((off, sz), _)| (*off, *sz));

    for ((off, sz), canonical) in entries {
        let upper = canonical.to_ascii_uppercase();
        name_index.entry(upper).or_insert((off, sz));
        for (left, right) in SYNONYMS {
            if canonical.eq_ignore_ascii_case(left) {
                name_index
                    .entry(right.to_ascii_uppercase())
                    .or_insert((off, sz));
            }
        }
    }
}

/// Load (or return cached) [`RegisterModel`] for `language_id`.
pub fn register_model_for_language(language_id: &str) -> Option<Arc<RegisterModel>> {
    let cached = model_cache().read().ok()?.get(language_id).cloned();
    let slot = if let Some(slot) = cached {
        slot
    } else {
        model_cache()
            .write()
            .ok()?
            .entry(language_id.to_owned())
            .or_default()
            .clone()
    };
    let model = slot.get_or_build(|| build_register_model_for_language(language_id));
    if model.is_none() {
        // Failed language/resource lookups were never cached. Avoid retaining
        // an empty slot for every unknown language, while allowing retries.
        if let Ok(mut cache) = model_cache().write() {
            if slot.model.get().is_none()
                && cache
                    .get(language_id)
                    .is_some_and(|cached| Arc::ptr_eq(cached, &slot))
            {
                cache.remove(language_id);
            }
        }
    }
    model
}

/// Build an uncached [`RegisterModel`] directly from the `.slaspec` for `language_id`.
pub fn build_register_model_for_language(language_id: &str) -> Option<Arc<RegisterModel>> {
    let languages_root = sleigh_languages_root();
    let slaspec = global_language_slaspec_index(&languages_root)
        .get(language_id)?
        .clone();
    let parsed = parse_registers_from_slaspec(&slaspec).ok()?;
    Some(Arc::new(RegisterModel::build_from_parsed(&parsed)))
}

/// Cached [`RegisterModel`] for a [`CallingConvention`] preview/default language pair.
pub fn register_model_for_abi(abi: CallingConvention) -> Option<Arc<RegisterModel>> {
    let options = minimal_options_for_abi(abi);
    super::apply::default_cspec_pair(&options)
        .and_then(|(lang, _)| register_model_for_language(&lang))
}

fn minimal_options_for_abi(abi: CallingConvention) -> crate::NirRenderOptions {
    let (is_64bit, pointer_size) = match abi {
        CallingConvention::WindowsX64
        | CallingConvention::SystemVAmd64
        | CallingConvention::AArch64
        | CallingConvention::PowerPc64
        | CallingConvention::Mips64
        | CallingConvention::LoongArch64 => (true, 8),
        _ => (false, 4),
    };
    let is_big_endian = matches!(
        abi,
        CallingConvention::PowerPc32 | CallingConvention::PowerPc64
    );
    crate::NirRenderOptions {
        calling_convention: abi,
        is_64bit,
        is_big_endian,
        pointer_size,
        format: "PE".to_string(),
        ..Default::default()
    }
}

/// Build a [`RegisterNamer`] from ABI defaults (no cspec param offsets unless supplied).
fn group_sla_map_by_offset(map: &HashMap<(u64, u32), String>) -> HashMap<u64, Vec<(u32, String)>> {
    let mut by_offset: HashMap<u64, Vec<(u32, String)>> = HashMap::default();
    for (&(offset, size), name) in map {
        by_offset
            .entry(offset)
            .or_default()
            .push((size, name.clone()));
    }
    // HashMap iteration order is per-process; order variants so the covering
    // lookup is reproducible.
    for variants in by_offset.values_mut() {
        variants.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    }
    by_offset
}

/// The two maps a namer derives from an options' register map, for the
/// register maps seen most recently.
///
/// A namer is built several times per function (builder, entry analysis,
/// scalar SSA, callee previews) from options that carry the same register
/// map every time, and each build copied every name twice. Entries are
/// matched by content, so a caller that edits its map gets its own entry.
static SLA_MAPS_BY_SOURCE: RwLock<Vec<DerivedSlaMaps>> = RwLock::new(Vec::new());

type DerivedSlaMaps = (
    Arc<HashMap<(u64, u32), String>>,
    Arc<HashMap<u64, Vec<(u32, String)>>>,
);

/// Register maps kept: one per language in use, with room for a few edits.
const SLA_MAPS_KEPT: usize = 8;

fn sla_maps_for_source<S: std::hash::BuildHasher>(
    source: &std::collections::HashMap<(u64, u32), String, S>,
) -> DerivedSlaMaps {
    let same = |kept: &HashMap<(u64, u32), String>| {
        kept.len() == source.len() && source.iter().all(|(key, name)| kept.get(key) == Some(name))
    };
    if let Some((map, by_offset)) = SLA_MAPS_BY_SOURCE
        .read()
        .expect("sla map cache poisoned")
        .iter()
        .find(|(map, _)| same(map))
    {
        return (Arc::clone(map), Arc::clone(by_offset));
    }
    let map: Arc<HashMap<(u64, u32), String>> = Arc::new(
        source
            .iter()
            .map(|(&key, name)| (key, name.clone()))
            .collect(),
    );
    let by_offset = Arc::new(group_sla_map_by_offset(&map));
    let mut cache = SLA_MAPS_BY_SOURCE.write().expect("sla map cache poisoned");
    if cache.len() >= SLA_MAPS_KEPT {
        cache.remove(0);
    }
    cache.push((Arc::clone(&map), Arc::clone(&by_offset)));
    (map, by_offset)
}

type SlaMaps = (
    Option<std::sync::Arc<HashMap<(u64, u32), String>>>,
    Option<std::sync::Arc<HashMap<u64, Vec<(u32, String)>>>>,
);

/// The two register-name maps for an ABI, built once per ABI.
///
/// They depend on nothing but the `CallingConvention`, and this used to
/// rebuild both on every call -- `to_offset_map` clones the whole map and
/// `group_sla_map_by_offset` clones every name again. `register_namer` is
/// called from varnode lowering, down the SESE-region recursion, so on a
/// `bash` decompile `group_sla_map_by_offset` alone was 7.6% of the profile
/// before counting the allocator traffic its `String` clones caused.
///
/// Shared by `Arc`: both maps are read-only after construction (`sla_map` is
/// only ever reached through `as_ref`). The per-namer fields that do get
/// written -- parameter offsets, pointer size -- stay owned per instance.
fn sla_maps_for_abi(abi: CallingConvention) -> SlaMaps {
    // A `Vec`, not a map: `CallingConvention` has a handful of variants and
    // does not derive `Hash`, and a linear scan over five entries is not worth
    // widening a core type's derives for.
    static CACHE: std::sync::OnceLock<std::sync::Mutex<Vec<(CallingConvention, SlaMaps)>>> =
        std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(Vec::new()));
    if let Some(hit) = cache
        .lock()
        .expect("register-namer cache poisoned")
        .iter()
        .find(|(cached, _)| *cached == abi)
        .map(|(_, maps)| maps.clone())
    {
        return hit;
    }
    // Built outside the lock: two callers racing here build the same maps from
    // the same static model, and the loser's copy is dropped.
    let model = register_model_for_abi(abi);
    let sla_map = model
        .as_ref()
        .map(|m| std::sync::Arc::new(m.to_offset_map()));
    let sla_map_by_offset = sla_map
        .as_ref()
        .map(|map| std::sync::Arc::new(group_sla_map_by_offset(map)));
    let maps = (sla_map, sla_map_by_offset);
    cache
        .lock()
        .expect("register-namer cache poisoned")
        .push((abi, maps.clone()));
    maps
}

/// Construct a [`RegisterNamer`] for `abi` populated with its cached model and SLA register map.
pub fn register_namer_for_abi(abi: CallingConvention) -> RegisterNamer {
    let model = register_model_for_abi(abi);
    let (sla_map, sla_map_by_offset) = sla_maps_for_abi(abi);
    RegisterNamer {
        abi,
        sla_map,
        sla_map_by_offset,
        int_param_offsets: Vec::new(),
        float_param_offsets: Vec::new(),
        float_shares_int_slots: false,
        return_offset: model.as_ref().and_then(|m| m.return_offset()),
        float_return_offset: None,
        return_target: model.as_ref().and_then(|m| m.return_target_offset()),
        stack_pointer_offset: None,
        is_big_endian: minimal_options_for_abi(abi).is_big_endian,
        model,
        pointer_size: minimal_options_for_abi(abi).pointer_size,
    }
}

/// Construct a [`RegisterNamer`] from `options` (delegates to [`RegisterNamer::from_options`]).
pub fn register_namer_from_options(options: &crate::NirRenderOptions) -> RegisterNamer {
    RegisterNamer::from_options(options)
}

/// Populate `options.sla_register_map` from the SLA register model for `language_id`.
pub fn apply_register_model_for_language(
    options: &mut crate::NirRenderOptions,
    language_id: &str,
) -> bool {
    let Some(model) = register_model_for_language(language_id) else {
        return false;
    };
    options.sla_register_map = Some(model.to_offset_map().into_iter().collect());
    true
}

/// Populate `options.sla_register_map` using the default preview/test language pair.
pub fn apply_register_model_for_options(options: &mut crate::NirRenderOptions) -> bool {
    let Some((language_id, _)) = super::apply::default_cspec_pair(options) else {
        return false;
    };
    apply_register_model_for_language(options, &language_id)
}

/// Space-aware SLA-first register naming helper.
#[derive(Debug, Clone)]
pub struct RegisterNamer {
    /// Active calling convention used for ABI fallback naming and width rules.
    pub abi: CallingConvention,
    /// Optional `(offset, size)`-to-name register map extracted from the `.sla` artifact.
    pub sla_map: Option<std::sync::Arc<HashMap<(u64, u32), String>>>,
    /// `sla_map` grouped by offset, built once alongside it. `hw_name_at`'s
    /// "any size >= prefer_size at this offset" fallback used to do
    /// `sla_map.iter().find(...)` -- an O(map size) scan on every call, and
    /// this is one of the hottest functions in varnode lowering (called on
    /// the deep SESE-region-search recursion). Grouping by offset up front
    /// turns that into an O(variants at this offset) scan instead.
    sla_map_by_offset: Option<std::sync::Arc<HashMap<u64, Vec<(u32, String)>>>>,
    /// Ordered integer parameter register offsets in REGISTER space.
    pub int_param_offsets: Vec<u64>,
    /// Float parameter register offsets from `.cspec`. See
    /// `ResolvedPrototype::float_param_offsets`.
    pub float_param_offsets: Vec<u64>,
    /// True when `<group>` pairs the float and integer lists slot-for-slot.
    pub float_shares_int_slots: bool,
    /// Primary integer return register offset in REGISTER space, if known.
    pub return_offset: Option<u64>,
    /// Float/double return register offset (e.g. x86's `ST0`) from `.cspec`,
    /// when the active prototype declares one. See
    /// `ResolvedPrototype::float_return_offset` for why this is distinct
    /// from `return_offset`.
    pub float_return_offset: Option<u64>,
    /// Link-register `(offset, size)` pair when known.
    pub return_target: Option<(u64, u32)>,
    /// Stack pointer offset in REGISTER space, if configured.
    pub stack_pointer_offset: Option<u64>,
    /// The target stores multi-byte values most-significant byte first.
    pub is_big_endian: bool,
    /// Resolved [`RegisterModel`] for alias families and register lookups.
    pub model: Option<Arc<RegisterModel>>,
    /// Target pointer width in bytes used for default register sizing.
    pub pointer_size: u32,
}

impl RegisterNamer {
    pub fn from_options(options: &crate::NirRenderOptions) -> Self {
        let model = super::apply::default_cspec_pair(options)
            .and_then(|(lang, _)| register_model_for_language(&lang));
        let (sla_map, sla_map_by_offset) = match options.sla_register_map.as_ref() {
            Some(source) => {
                let (map, by_offset) = sla_maps_for_source(source);
                (Some(map), Some(by_offset))
            }
            None => (None, None),
        };
        Self {
            abi: options.calling_convention,
            sla_map,
            sla_map_by_offset,
            int_param_offsets: super::apply::int_param_offsets(options).to_vec(),
            float_param_offsets: options
                .cspec_float_param_offsets
                .clone()
                .unwrap_or_default(),
            float_shares_int_slots: options.cspec_float_shares_int_slots,
            return_offset: options.cspec_return_offset,
            float_return_offset: options.cspec_float_return_offset,
            return_target: model
                .as_ref()
                .and_then(|m| m.return_target_offset())
                .or(options.cspec_return_target),
            stack_pointer_offset: options.cspec_stack_pointer_offset,
            is_big_endian: options.is_big_endian,
            model,
            pointer_size: options.pointer_size,
        }
    }

    pub fn is_stack_pointer_varnode(&self, vn: &Varnode) -> bool {
        if is_register_space_id(vn.space_id) && self.stack_pointer_offset == Some(vn.offset) {
            return true;
        }
        let Some(name) = self.hw_name(vn) else {
            return false;
        };
        match self.abi {
            CallingConvention::WindowsX64
            | CallingConvention::SystemVAmd64
            | CallingConvention::X86_32 => {
                matches!(name.as_str(), "rsp" | "esp" | "sp")
            }
            CallingConvention::AArch64 => name == "sp",
            CallingConvention::Arm32 => matches!(name.as_str(), "sp" | "r13"),
            CallingConvention::PowerPc32 | CallingConvention::PowerPc64 => name == "r1",
            CallingConvention::Mips32
            | CallingConvention::Mips64
            | CallingConvention::LoongArch32
            | CallingConvention::LoongArch64
            | CallingConvention::Generic => name == "sp",
        }
    }

    pub fn is_frame_pointer_varnode(&self, vn: &Varnode) -> bool {
        let Some(name) = self.hw_name(vn) else {
            return false;
        };
        match self.abi {
            CallingConvention::WindowsX64
            | CallingConvention::SystemVAmd64
            | CallingConvention::X86_32 => {
                matches!(name.as_str(), "rbp" | "ebp" | "bp")
            }
            CallingConvention::AArch64 => matches!(name.as_str(), "x29" | "w29" | "fp"),
            CallingConvention::Arm32 => matches!(name.as_str(), "r11" | "fp"),
            CallingConvention::PowerPc32 | CallingConvention::PowerPc64 => name == "r31",
            CallingConvention::Mips32 | CallingConvention::Mips64 => {
                matches!(name.as_str(), "s8" | "fp")
            }
            CallingConvention::LoongArch32 | CallingConvention::LoongArch64 => {
                matches!(name.as_str(), "fp" | "s9" | "r22")
            }
            CallingConvention::Generic => name == "fp",
        }
    }

    pub fn hw_name(&self, vn: &Varnode) -> Option<String> {
        if vn.space_id == UNIQUE_SPACE_ID {
            if matches!(
                self.abi,
                CallingConvention::WindowsX64
                    | CallingConvention::SystemVAmd64
                    | CallingConvention::X86_32
            ) {
                if let Some(name) = unique_x86_register_name(vn.offset, vn.size) {
                    return Some(name.to_string());
                }
                if vn.offset >= X86_REG_BASE {
                    let native = vn.offset - X86_REG_BASE;
                    return self.hw_name_at(native, vn.size).or_else(|| {
                        self.model
                            .as_ref()
                            .and_then(|m| m.name_for(native, vn.size).map(str::to_string))
                    });
                }
            }
            return None;
        }
        if !is_register_space_id(vn.space_id) {
            return None;
        }
        self.hw_name_at(vn.offset, vn.size)
    }

    /// True when the varnode is in an architectural register space, or is a
    /// recognized legacy x86 unique-space register alias.
    pub fn is_architectural_register_varnode(&self, vn: &Varnode) -> bool {
        is_register_space_id(vn.space_id)
            || (vn.space_id == UNIQUE_SPACE_ID && self.hw_name(vn).is_some())
    }

    /// Whether this exact register stores the Windows TEB segment base.
    /// Callers must first establish the Windows target environment.
    pub fn is_windows_teb_base(&self, vn: &Varnode) -> bool {
        let name = match self.abi {
            CallingConvention::WindowsX64 => "gs_offset",
            CallingConvention::X86_32 => "fs_offset",
            _ => return false,
        };
        if !is_register_space_id(vn.space_id) || vn.size != self.pointer_size {
            return false;
        }
        self.sla_map
            .as_ref()
            .and_then(|map| map.get(&(vn.offset, vn.size)).map(String::as_str))
            .or_else(|| self.model.as_ref()?.exact_name_for(vn.offset, vn.size))
            .is_some_and(|register| register.eq_ignore_ascii_case(name))
    }

    pub fn hw_name_at(&self, offset: u64, size: u32) -> Option<String> {
        if matches!(
            self.abi,
            CallingConvention::WindowsX64 | CallingConvention::SystemVAmd64
        ) && size == 1
            && is_x64_canonical_gpr_slot(offset)
        {
            return self.hw_name_at(offset, 8);
        }
        // SLA EFLAGS bits at 0x200.. (CF/ZF/SF/OF/…). Must be distinct names —
        // never collapse to the shared `"reg"` fallback (destroys Jcc recovery).
        if matches!(
            self.abi,
            CallingConvention::WindowsX64
                | CallingConvention::SystemVAmd64
                | CallingConvention::X86_32
        ) && size == 1
            && (0x200..0x280).contains(&offset)
        {
            if let Some(name) = x86_register_space_flag_name(offset, size) {
                return Some(name.to_string());
            }
            // Reserved flag slots (F1/F3/…) stay unnamed rather than sharing `"reg"`.
            return None;
        }
        if matches!(
            self.abi,
            CallingConvention::WindowsX64 | CallingConvention::SystemVAmd64
        ) && self.pointer_size == 8
            && size == 4
            && is_x64_canonical_gpr_slot(offset)
            && let Some(name) = self.x64_canonical_hw_name(offset, 8)
        {
            return Some(name);
        }
        let prefer_size = self.preferred_lookup_size(offset, size);
        if let Some(map) = self.sla_map.as_ref() {
            if let Some(name) = map.get(&(offset, prefer_size)) {
                return Some(name.to_ascii_lowercase());
            }
            if prefer_size != size {
                if let Some(name) = map.get(&(offset, size)) {
                    return Some(name.to_ascii_lowercase());
                }
            }
            if let Some((_, name)) = self
                .sla_map_by_offset
                .as_ref()
                .and_then(|by_offset| by_offset.get(&offset))
                .and_then(|variants| {
                    variants
                        .iter()
                        .filter(|(sz, _)| *sz >= prefer_size)
                        .min_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)))
                })
            {
                return Some(name.to_ascii_lowercase());
            }
        }
        self.model
            .as_ref()
            .and_then(|m| m.exact_name_for(offset, size).map(str::to_string))
            .or_else(|| {
                if matches!(
                    self.abi,
                    CallingConvention::WindowsX64 | CallingConvention::SystemVAmd64
                ) && size == 4
                    && self.pointer_size == 8
                    && is_x64_canonical_gpr_slot(offset)
                {
                    if let Some(map) = self.sla_map.as_ref() {
                        if let Some(name) = map.get(&(offset, 8)) {
                            return Some(name.to_ascii_lowercase());
                        }
                    }
                    return self
                        .model
                        .as_ref()
                        .and_then(|m| m.name_for(offset, 8).map(str::to_string));
                }
                None
            })
            .or_else(|| {
                self.model.as_ref().and_then(|m| {
                    m.name_for(offset, prefer_size)
                        .or_else(|| m.name_for(offset, size))
                        .map(str::to_string)
                })
            })
            .or_else(|| x86_ia32_low_gpr_name(self.abi, offset, size))
            .or_else(|| x86_64_low_gpr_name(self.abi, offset, size))
            .or_else(|| {
                if self.is_big_endian && size > 0 {
                    self.big_endian_covering_hw_name(offset, size)
                } else {
                    None
                }
            })
    }

    fn big_endian_covering_hw_name(&self, offset: u64, size: u32) -> Option<String> {
        let access_end = offset.checked_add(u64::from(size))?;
        let map = self.sla_map.as_ref()?;
        let pick = |exact_lsb_end: bool| {
            map.iter()
                .filter(|&(&(reg_off, reg_sz), _)| {
                    reg_off < offset
                        && reg_sz > size
                        && reg_off
                            .checked_add(u64::from(reg_sz))
                            .is_some_and(|reg_end| {
                                if exact_lsb_end {
                                    reg_end == access_end
                                } else {
                                    access_end <= reg_end
                                }
                            })
                })
                .min_by(|((off_a, sz_a), name_a), ((off_b, sz_b), name_b)| {
                    sz_a.cmp(&sz_b)
                        .then_with(|| off_b.cmp(&off_a))
                        .then_with(|| name_a.cmp(name_b))
                })
                .map(|(_, name)| name.to_ascii_lowercase())
        };
        pick(true).or_else(|| pick(false))
    }

    fn x64_canonical_hw_name(&self, offset: u64, size: u32) -> Option<String> {
        if let Some(map) = self.sla_map.as_ref() {
            if let Some(name) = map.get(&(offset, size)) {
                return Some(name.to_ascii_lowercase());
            }
        }
        self.model
            .as_ref()
            .and_then(|m| m.name_for(offset, size).map(str::to_string))
    }

    fn preferred_lookup_size(&self, offset: u64, size: u32) -> u32 {
        match self.abi {
            CallingConvention::WindowsX64 | CallingConvention::SystemVAmd64 => {
                if size == 4 {
                    return 4;
                }
                if self
                    .sla_map
                    .as_ref()
                    .is_some_and(|map| map.contains_key(&(offset, 8)))
                    || self
                        .model
                        .as_ref()
                        .is_some_and(|m| m.exact_name_for(offset, 8).is_some())
                {
                    8
                } else {
                    size
                }
            }
            _ => size,
        }
    }

    pub fn register_name_with_param_owned(
        &self,
        offset: u64,
        size: u32,
    ) -> Option<(String, Option<usize>)> {
        let hw_name = self.hw_name_at(offset, size)?;
        let (param_idx, preserve_hw_name) = match self.abi {
            CallingConvention::WindowsX64
            | CallingConvention::SystemVAmd64
            | CallingConvention::X86_32 => {
                let slot_size = u64::from(self.param_slot_size());
                let access_end = (size > 0)
                    .then(|| offset.checked_add(u64::from(size)))
                    .flatten()?;
                let idx = self.int_param_offsets.iter().position(|&param_offset| {
                    param_offset
                        .checked_add(slot_size)
                        .is_some_and(|slot_end| offset >= param_offset && access_end <= slot_end)
                });
                // High-byte slices (e.g. CH/DH) occupy a non-zero offset within the
                // slot: report their ABI slot index while keeping their distinct
                // hardware name so lowering does not alias them to the full slot.
                let is_high_slice = idx.is_some_and(|slot| offset != self.int_param_offsets[slot]);
                (idx, is_high_slice)
            }
            _ => {
                let idx = if let Some(model) = self.model.as_ref() {
                    model.family_index(&hw_name).and_then(|name_family| {
                        self.int_param_offsets.iter().position(|&param_offset| {
                            model
                                .name_for(param_offset, self.param_slot_size())
                                .and_then(|n| model.family_index(n))
                                == Some(name_family)
                        })
                    })
                } else {
                    let slot_size = u64::from(self.param_slot_size());
                    let access_end = (size > 0)
                        .then(|| offset.checked_add(u64::from(size)))
                        .flatten()?;
                    self.int_param_offsets.iter().position(|&param_offset| {
                        param_offset.checked_add(slot_size).is_some_and(|slot_end| {
                            offset >= param_offset && access_end <= slot_end
                        })
                    })
                };
                (idx, false)
            }
        };
        match param_idx {
            Some(idx) if preserve_hw_name => Some((hw_name, Some(idx))),
            Some(idx) => Some((format!("param_{}", idx + 1), Some(idx))),
            None => Some((hw_name, None)),
        }
    }

    /// Return the integer ABI parameter slot written by a register varnode.
    ///
    /// Unlike `register_name_with_param_owned`, this method validates the
    /// varnode's address space. It also recognizes the legacy x86 unique-space
    /// aliases that encode physical registers, while leaving ordinary unique
    /// temporaries and non-register spaces unclassified.
    pub fn integer_param_slot_for_varnode(&self, vn: &Varnode) -> Option<usize> {
        let hw_name = self.hw_name(vn)?;
        if is_register_space_id(vn.space_id) {
            return self.register_name_with_param_owned(vn.offset, vn.size)?.1;
        }
        if vn.space_id != UNIQUE_SPACE_ID {
            return None;
        }

        let model = self.model.as_ref()?;
        if let Some((reg_offset, reg_size)) = model.lookup_name(&hw_name) {
            return self.register_name_with_param_owned(reg_offset, reg_size)?.1;
        }
        let family = model.family_index(&hw_name)?;
        self.int_param_offsets.iter().position(|&offset| {
            model
                .name_for(offset, self.param_slot_size())
                .and_then(|name| model.family_index(name))
                == Some(family)
        })
    }

    pub fn param_slot_size(&self) -> u32 {
        match self.abi {
            CallingConvention::AArch64
            | CallingConvention::PowerPc64
            | CallingConvention::Mips64
            | CallingConvention::LoongArch64 => 8,
            CallingConvention::Arm32
            | CallingConvention::PowerPc32
            | CallingConvention::Mips32
            | CallingConvention::LoongArch32 => 4,
            CallingConvention::WindowsX64 | CallingConvention::SystemVAmd64 => 8,
            CallingConvention::X86_32 => 4,
            CallingConvention::Generic => self.pointer_size.clamp(1, 8),
        }
    }

    fn has_exact_register_variant(&self, offset: u64, size: u32) -> bool {
        self.sla_map
            .as_ref()
            .is_some_and(|map| map.contains_key(&(offset, size)))
            || self
                .model
                .as_ref()
                .is_some_and(|model| model.exact_name_for(offset, size).is_some())
    }

    fn float_return_register_size(&self, offset: u64) -> u32 {
        // The cspec gives us the storage offset, while the SLA gives us the
        // scalar view that p-code will actually use. Prefer the exact scalar
        // variants over a covering vector register: XMM0 is 16 bytes, but its
        // ABI float/double carrier is XMM0_Qa (8 bytes), and ST0 is 10 bytes.
        [10, 8, 4]
            .into_iter()
            .find(|&size| self.has_exact_register_variant(offset, size))
            .unwrap_or_else(|| self.pointer_size.clamp(4, 8))
    }

    /// The two registers the unwinder fills in on entering a landing pad: the
    /// exception object pointer, then the handler selector. Both are *defined*
    /// there, by the personality routine, not read from the function's
    /// caller. Per-ABI register names are ISA data (the Itanium ABI's
    /// `__builtin_eh_return_data_regno(0/1)`); the offsets come from the
    /// language's own register map, so an ABI that is not listed, or a register
    /// the map does not carry, yields nothing and callers leave the pad alone.
    pub fn exception_data_registers(&self) -> Vec<Varnode> {
        let names: [&str; 2] = match self.abi {
            CallingConvention::SystemVAmd64 => ["rax", "rdx"],
            CallingConvention::X86_32 => ["eax", "edx"],
            CallingConvention::AArch64 => ["x0", "x1"],
            CallingConvention::Arm32 => ["r0", "r1"],
            _ => return Vec::new(),
        };
        let Some(map) = self.sla_map.as_ref() else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(2);
        for name in names {
            let Some((&(offset, size), _)) = map.iter().find(|((_, size), candidate)| {
                *size == self.pointer_size && candidate.eq_ignore_ascii_case(name)
            }) else {
                return Vec::new();
            };
            out.push(Varnode {
                space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
                offset,
                size,
                is_constant: false,
                constant_val: 0,
            });
        }
        out
    }

    /// Candidate varnodes for a scalar floating-point ABI return carrier.
    ///
    /// The integer and floating return slots are independent cspec facts. Keep
    /// the existing space ordering used by `primary_return_registers`, but do
    /// not add the x86 UNIQUE GPR view: floating carriers are represented by
    /// the REGISTER-space XMM/ST views, with the builder adding its runtime
    /// register-space spelling when needed.
    pub fn float_return_registers(&self) -> Vec<Varnode> {
        let Some(offset) = self.float_return_offset else {
            return Vec::new();
        };
        let size = self.float_return_register_size(offset);
        let mut out = Vec::with_capacity(3);
        if matches!(
            self.abi,
            CallingConvention::WindowsX64
                | CallingConvention::SystemVAmd64
                | CallingConvention::X86_32
        ) {
            out.push(Varnode {
                space_id: REGISTER_SPACE_ID,
                offset,
                size,
                is_constant: false,
                constant_val: 0,
            });
        } else {
            out.push(Varnode {
                space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
                offset,
                size,
                is_constant: false,
                constant_val: 0,
            });
            out.push(Varnode {
                space_id: REGISTER_SPACE_ID,
                offset,
                size,
                is_constant: false,
                constant_val: 0,
            });
        }
        if matches!(
            self.abi,
            CallingConvention::LoongArch32 | CallingConvention::LoongArch64
        ) {
            out.push(Varnode {
                space_id: RUST_SLEIGH_ALT_REGISTER_SPACE_ID,
                offset,
                size,
                is_constant: false,
                constant_val: 0,
            });
        }
        out
    }

    /// All ABI return carriers that a call may define, in stable integer-first
    /// order. Keeping `primary_return_registers` separate is important for
    /// control-flow/return recovery, which reasons specifically about the
    /// integer/pointer return slot.
    pub fn return_registers(&self) -> Vec<Varnode> {
        let mut out = self.primary_return_registers();
        for candidate in self.float_return_registers() {
            if !out.iter().any(|existing| {
                existing.space_id == candidate.space_id
                    && existing.offset == candidate.offset
                    && existing.size == candidate.size
            }) {
                out.push(candidate);
            }
        }
        out
    }

    pub fn is_float_return_register(&self, vn: &Varnode) -> bool {
        let Some(offset) = self.float_return_offset else {
            return false;
        };
        if !is_register_space_id(vn.space_id) || vn.offset != offset {
            return false;
        }
        let expected_size = self.float_return_register_size(offset);
        if expected_size > 8 {
            vn.size == expected_size
        } else {
            // The same ABI slot carries both float (4) and double (8).
            vn.size <= 8
        }
    }

    pub fn is_primary_return_register(&self, vn: &Varnode) -> bool {
        if vn.space_id == UNIQUE_SPACE_ID {
            return unique_x86_register_name(vn.offset, vn.size)
                .is_some_and(|n| n == "rax" || n == "eax");
        }
        if !is_register_space_id(vn.space_id) {
            return false;
        }
        // Float/double-returning functions return through a *different*
        // register than int/pointer-returning ones (e.g. x86's ST0 vs. EAX).
        // Check it independently of `return_offset`, since a prototype can
        // declare both and only one is live for a given function. Full vector
        // writes remain excluded by `is_float_return_register`.
        if self.is_float_return_register(vn) {
            return true;
        }
        if let Some(ret_off) = self.return_offset {
            if vn.offset == ret_off {
                return true;
            }
            if self.is_big_endian {
                let slot_size = self.param_slot_size();
                if vn.size > 0
                    && vn.size < slot_size
                    && vn.offset == ret_off.saturating_add(u64::from(slot_size - vn.size))
                {
                    return true;
                }
            }
            if self.abi != CallingConvention::AArch64 {
                return false;
            }
        }
        match self.abi {
            CallingConvention::AArch64 => {
                if vn.offset == 0 {
                    return false;
                }
                self.model
                    .as_ref()
                    .and_then(|m| m.family_index("x0"))
                    .is_some_and(|fam| {
                        self.hw_name_at(vn.offset, vn.size)
                            .and_then(|n| self.model.as_ref().and_then(|m| m.family_index(&n)))
                            == Some(fam)
                    })
            }
            CallingConvention::Arm32 => vn.offset == 0x20,
            CallingConvention::PowerPc32 => vn.offset == 0x0c,
            CallingConvention::PowerPc64 => vn.offset == 0x18,
            CallingConvention::LoongArch32 => vn.offset == 0x110,
            CallingConvention::LoongArch64 => vn.offset == 0x120,
            CallingConvention::Mips32 => vn.offset == 0x08,
            CallingConvention::Mips64 => vn.offset == 0x10,
            CallingConvention::WindowsX64
            | CallingConvention::SystemVAmd64
            | CallingConvention::X86_32 => vn.offset == 0x00,
            CallingConvention::Generic => false,
        }
    }

    pub fn is_return_target_register(&self, vn: &Varnode) -> bool {
        if !is_register_space_id(vn.space_id) {
            return false;
        }
        // The detected target is one register -- whichever of `lr`/`x30`/`ra`
        // the model found -- so it can only ever add to what the ABI knows,
        // never stand in for it. Returning on a miss here hid ARM's `pc`
        // behind a successful detection of `lr`.
        if let Some((off, sz)) = self.return_target
            && vn.offset == off
            && vn.size == sz
        {
            return true;
        }
        match self.abi {
            CallingConvention::AArch64 => self
                .model
                .as_ref()
                .and_then(|m| m.family_index("x30"))
                .is_some_and(|fam| {
                    self.hw_name_at(vn.offset, vn.size)
                        .and_then(|n| self.model.as_ref().and_then(|m| m.family_index(&n)))
                        == Some(fam)
                }),
            // `lr` holds the address a `bx lr` returns to; `pc` is where a
            // `pop {..., pc}` puts it. Only `lr` was listed, so the pop form
            // fell through to being treated as a returned *value* -- ARM
            // functions handed back their own return address, Thumb bit
            // cleared, in place of `r0`.
            CallingConvention::Arm32 => matches!(
                self.hw_name_at(vn.offset, vn.size).as_deref(),
                Some("lr") | Some("pc")
            ),
            CallingConvention::PowerPc32 | CallingConvention::PowerPc64 => {
                self.hw_name_at(vn.offset, vn.size).as_deref() == Some("lr")
            }
            CallingConvention::LoongArch32 | CallingConvention::LoongArch64 => {
                self.hw_name_at(vn.offset, vn.size).as_deref() == Some("ra")
            }
            CallingConvention::Mips32 | CallingConvention::Mips64 => {
                self.hw_name_at(vn.offset, vn.size).as_deref() == Some("ra")
            }
            CallingConvention::WindowsX64
            | CallingConvention::SystemVAmd64
            | CallingConvention::X86_32
            | CallingConvention::Generic => false,
        }
    }

    /// Candidate varnodes for "the register holding this function's return
    /// value," most-likely-correct first.
    ///
    /// x86's `REGISTER_SPACE_ID` offsets happen to coincide with its real
    /// hardware GPR numbering (`x86_ia32_low_gpr_name`: offset 0 = EAX,
    /// 4 = ECX, ...), so `REGISTER_SPACE_ID` stays x86's first candidate --
    /// changing that order broke real, previously-passing unit tests whose
    /// synthetic p-code relies on it for live-register *naming* even
    /// without an explicit def. Non-x86 architectures (AArch64/ARM32/
    /// PowerPC/Mips/LoongArch) have no such coincidence: confirmed via a
    /// real `aarch64-linux-gnu-gcc`-compiled `int cmp(int,int)` fixture
    /// (three-way-branch function, shared epilogue block) that
    /// `REGISTER_SPACE_ID` at AArch64's default return offset resolves to
    /// the *link register* name ("x30"), not X0 -- `RUST_SLEIGH_REGISTER_
    /// SPACE_ID` is what the live pipeline's own p-code for these
    /// architectures actually uses (confirmed via a real `raw-pcode`
    /// dump), so it goes first there instead. `REGISTER_SPACE_ID` is kept
    /// as a second candidate everywhere rather than removed, in case some
    /// other consumer still needs it for real Ghidra-space-numbered input.
    pub fn primary_return_registers(&self) -> Vec<Varnode> {
        if self.abi == CallingConvention::Generic && self.return_offset.is_none() {
            return Vec::new();
        }
        let pointer_size = self.pointer_size;
        let offset = self
            .return_offset
            .unwrap_or_else(|| default_return_offset(self.abi));
        let register_space_candidate = Varnode {
            space_id: REGISTER_SPACE_ID,
            offset,
            size: pointer_size,
            is_constant: false,
            constant_val: 0,
        };
        let mut out = Vec::with_capacity(3);
        if matches!(
            self.abi,
            CallingConvention::WindowsX64
                | CallingConvention::SystemVAmd64
                | CallingConvention::X86_32
        ) {
            out.push(register_space_candidate.clone());
            out.push(Varnode {
                space_id: UNIQUE_SPACE_ID,
                offset: X86_REG_BASE,
                size: pointer_size,
                is_constant: false,
                constant_val: 0,
            });
        } else {
            out.push(Varnode {
                space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
                offset,
                size: pointer_size,
                is_constant: false,
                constant_val: 0,
            });
            out.push(register_space_candidate);
        }
        if matches!(
            self.abi,
            CallingConvention::LoongArch32 | CallingConvention::LoongArch64
        ) {
            out.push(Varnode {
                space_id: RUST_SLEIGH_ALT_REGISTER_SPACE_ID,
                offset,
                size: pointer_size,
                is_constant: false,
                constant_val: 0,
            });
        }
        out
    }

    pub fn gpr_family_index_at(&self, offset: u64, size: u32) -> Option<usize> {
        let hw_name = self.hw_name_at(offset, size)?;
        self.model
            .as_ref()
            .and_then(|m| m.family_index(&hw_name))
            .or_else(|| {
                matches!(
                    self.abi,
                    CallingConvention::WindowsX64
                        | CallingConvention::SystemVAmd64
                        | CallingConvention::X86_32
                )
                .then(|| fission_pcode_ir::arch::x86::x86_gpr_family_index(hw_name.as_str()))
                .flatten()
            })
    }

    pub fn gpr_family_index_for_name(&self, name: &str) -> Option<usize> {
        self.model
            .as_ref()
            .and_then(|m| m.family_index(name))
            .or_else(|| {
                matches!(
                    self.abi,
                    CallingConvention::WindowsX64
                        | CallingConvention::SystemVAmd64
                        | CallingConvention::X86_32
                )
                .then(|| fission_pcode_ir::arch::x86::x86_gpr_family_index(name))
                .flatten()
            })
    }

    pub fn is_known_gpr(&self, offset: u64, size: u32) -> bool {
        self.gpr_family_index_at(offset, size).is_some()
    }
}

fn is_x64_canonical_gpr_slot(offset: u64) -> bool {
    matches!(
        offset,
        0x00 | 0x08 | 0x10 | 0x18 | 0x20 | 0x28 | 0x30 | 0x38
    ) || ((0x80..=0xb8).contains(&offset) && offset % 8 == 0)
}

fn x86_ia32_low_gpr_name(abi: CallingConvention, offset: u64, size: u32) -> Option<String> {
    if size != 4 || abi != CallingConvention::X86_32 {
        return None;
    }
    Some(
        match offset {
            0x00 => "eax",
            0x04 => "ecx",
            0x08 => "edx",
            0x0c => "ebx",
            0x10 => "esp",
            0x14 => "ebp",
            0x18 => "esi",
            0x1c => "edi",
            _ => return None,
        }
        .to_string(),
    )
}

/// 32-bit views of the x86-64 GPRs. Unlike IA-32 these slots are 8 bytes apart
/// (`rax` 0x00, `rcx` 0x08, ...), with `r8`-`r15` at 0x80.
fn x86_64_low_gpr_name(abi: CallingConvention, offset: u64, size: u32) -> Option<String> {
    if size != 4
        || !matches!(
            abi,
            CallingConvention::WindowsX64 | CallingConvention::SystemVAmd64
        )
    {
        return None;
    }
    Some(
        match offset {
            0x00 => "eax",
            0x08 => "ecx",
            0x10 => "edx",
            0x18 => "ebx",
            0x20 => "esp",
            0x28 => "ebp",
            0x30 => "esi",
            0x38 => "edi",
            0x80 => "r8d",
            0x88 => "r9d",
            0x90 => "r10d",
            0x98 => "r11d",
            0xa0 => "r12d",
            0xa8 => "r13d",
            0xb0 => "r14d",
            0xb8 => "r15d",
            _ => return None,
        }
        .to_string(),
    )
}

fn default_return_offset(abi: CallingConvention) -> u64 {
    match abi {
        CallingConvention::AArch64 => 0x4000,
        CallingConvention::Arm32 => 0x20,
        CallingConvention::PowerPc32 => 0x0c,
        CallingConvention::PowerPc64 => 0x18,
        CallingConvention::LoongArch32 => 0x110,
        CallingConvention::LoongArch64 => 0x120,
        CallingConvention::Mips32 => 0x08,
        CallingConvention::Mips64 => 0x10,
        CallingConvention::WindowsX64
        | CallingConvention::SystemVAmd64
        | CallingConvention::X86_32 => 0x00,
        CallingConvention::Generic => 0x00,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CspecPentry, CspecPrototype};

    fn model_for(lang: &str) -> RegisterModel {
        register_model_for_language(lang)
            .map(|m| (*m).clone())
            .unwrap_or_else(|| panic!("missing register model for {lang}"))
    }

    #[test]
    fn x86_64_register_model_parity() {
        let model = model_for("x86:LE:64:default");
        for (off, expected) in [
            (0x00, "rax"),
            (0x08, "rcx"),
            (0x10, "rdx"),
            (0x18, "rbx"),
            (0x20, "rsp"),
            (0x28, "rbp"),
            (0x30, "rsi"),
            (0x38, "rdi"),
            (0x80, "r8"),
            (0x88, "r9"),
        ] {
            assert_eq!(
                model.name_for(off, 8).map(str::to_ascii_lowercase),
                Some(expected.to_string()),
                "offset 0x{off:x}"
            );
        }
    }

    #[test]
    fn aarch64_register_model_parity() {
        let model = model_for("AARCH64:LE:64:v8A");
        for i in 0..32_u64 {
            let off = 0x4000 + i * 8;
            let x = if i == 31 {
                "xzr".to_string()
            } else {
                format!("x{i}")
            };
            let w = if i == 31 {
                "wzr".to_string()
            } else {
                format!("w{i}")
            };
            assert_eq!(model.name_for(off, 8), Some(x.as_str()), "x register {i}");
            assert_eq!(model.name_for(off, 4), Some(w.as_str()), "w register {i}");
        }
        assert_eq!(model.name_for(0x08, 8), Some("sp"));
    }

    #[test]
    fn aarch64_be_w0_shares_family_with_x0() {
        let model = model_for("AARCH64:BE:64:v8A");
        let w0_family = model.family_index("w0").expect("w0 family");
        let x0_family = model.family_index("x0").expect("x0 family");
        assert_eq!(w0_family, x0_family);
        assert_eq!(model.name_for(0x4004, 4), Some("w0"));
        assert_eq!(model.name_for(0x4000, 8), Some("x0"));
    }

    #[test]
    fn arm32_register_model_parity() {
        let model = model_for("ARM:LE:32:v7");
        for i in 0..13_u64 {
            let off = 0x20 + i * 4;
            let name = format!("r{i}");
            assert_eq!(model.name_for(off, 4), Some(name.as_str()));
        }
        assert_eq!(model.name_for(0x54, 4), Some("sp"));
        assert_eq!(model.name_for(0x58, 4), Some("lr"));
        assert_eq!(model.name_for(0x5c, 4), Some("pc"));
    }

    #[test]
    fn powerpc32_register_model_parity() {
        let model = model_for("PowerPC:BE:32:default");
        for i in 0..32_u64 {
            let off = i * 4;
            let name = format!("r{i}");
            assert_eq!(model.name_for(off, 4), Some(name.as_str()));
        }
        assert_eq!(model.name_for(0x1020, 4), Some("lr"));
    }

    #[test]
    fn mips32_register_model_parity() {
        let model = model_for("MIPS:LE:32:default");
        const GPRS: [&str; 32] = [
            "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5",
            "t6", "t7", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "t8", "t9", "k0", "k1",
            "gp", "sp", "s8", "ra",
        ];
        for i in 0..32_u64 {
            let off = i * 4;
            let expected = GPRS[i as usize];
            assert_eq!(model.name_for(off, 4), Some(expected), "r{i}");
        }
    }

    #[test]
    fn loongarch64_register_model_parity() {
        let model = model_for("Loongarch:LE:64:lp64d");
        for i in 0..32_u64 {
            let off = 0x100 + i * 8;
            assert!(
                model.name_for(off, 8).is_some(),
                "missing register at idx {i} offset 0x{off:x}"
            );
        }
    }

    #[test]
    fn arm32_pc_is_a_return_target_not_a_returned_value() {
        use crate::RegisterNamer;
        use crate::{CallingConvention, NirRenderOptions};
        use fission_pcode_ir::pcode::Varnode;

        let options = NirRenderOptions {
            calling_convention: CallingConvention::Arm32,
            format: "ELF".to_string(),
            is_64bit: false,
            pointer_size: 4,
            ..Default::default()
        };
        let namer = RegisterNamer::from_options(&options);
        let reg = |offset: u64| Varnode {
            space_id: fission_pcode_ir::space::RUST_SLEIGH_REGISTER_SPACE_ID,
            offset,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        assert_eq!(namer.hw_name_at(0x58, 4).as_deref(), Some("lr"));
        assert_eq!(namer.hw_name_at(0x5c, 4).as_deref(), Some("pc"));

        // `bx lr` returns through `lr`; `pop {..., pc}` returns through `pc`.
        // Both are control targets. Only `lr` was recognised, and detecting it
        // short-circuited before the ABI could name `pc`, so the pop form was
        // read as returning a value -- ARM functions handed back their own
        // return address with the Thumb bit cleared, in place of `r0`.
        assert!(namer.is_return_target_register(&reg(0x58)), "lr");
        assert!(namer.is_return_target_register(&reg(0x5c)), "pc");
        // r0 carries the value, and must not be mistaken for the target.
        assert!(!namer.is_return_target_register(&reg(0x20)), "r0");
    }

    /// Derived register maps are reused by content: options carrying a
    /// different map must get maps built from it, not the ones kept for an
    /// earlier caller.
    #[test]
    fn derived_register_maps_follow_the_map_they_were_built_from() {
        let first: std::collections::HashMap<(u64, u32), String> = [
            ((0x1000, 4), "alpha".to_string()),
            ((0x2000, 4), "beta".to_string()),
        ]
        .into_iter()
        .collect();
        let mut second = first.clone();
        second.insert((0x1000, 4), "gamma".to_string());

        let (first_map, first_by_offset) = super::sla_maps_for_source(&first);
        let (second_map, second_by_offset) = super::sla_maps_for_source(&second);
        let (again_map, _) = super::sla_maps_for_source(&first);

        assert_eq!(
            first_map.get(&(0x1000, 4)).map(String::as_str),
            Some("alpha")
        );
        assert_eq!(
            second_map.get(&(0x1000, 4)).map(String::as_str),
            Some("gamma")
        );
        assert_eq!(first_by_offset[&0x1000], vec![(4, "alpha".to_string())]);
        assert_eq!(second_by_offset[&0x1000], vec![(4, "gamma".to_string())]);
        assert!(
            Arc::ptr_eq(&first_map, &again_map),
            "the same content is reused"
        );
    }

    #[test]
    fn x64_namer_names_register_space_eflags_bits() {
        use crate::RegisterNamer;
        use crate::{CallingConvention, NirRenderOptions};

        let options = NirRenderOptions {
            calling_convention: CallingConvention::WindowsX64,
            format: "PE".to_string(),
            pe_x64_only: true,
            is_64bit: true,
            pointer_size: 8,
            ..Default::default()
        };
        let namer = RegisterNamer::from_options(&options);
        assert_eq!(namer.hw_name_at(0x200, 1).as_deref(), Some("cf"));
        assert_eq!(namer.hw_name_at(0x206, 1).as_deref(), Some("zf"));
        assert_eq!(namer.hw_name_at(0x207, 1).as_deref(), Some("sf"));
        assert_eq!(namer.hw_name_at(0x20b, 1).as_deref(), Some("of"));
        // Distinct names — never a shared fallback for known flag bits.
        let names: Vec<_> = [0x200u64, 0x206, 0x207, 0x20b]
            .iter()
            .map(|o| namer.hw_name_at(*o, 1).expect("flag name"))
            .collect();
        let unique: std::collections::BTreeSet<_> = names.iter().cloned().collect();
        assert_eq!(unique.len(), 4, "flags must not share a name: {names:?}");
    }

    #[test]
    fn aarch64_be_namer_resolves_w0_at_high_half() {
        use crate::{CallingConvention, NirRenderOptions};
        use crate::{RegisterNamer, test_maps::sync_preview_cspec};

        let mut options = NirRenderOptions {
            calling_convention: CallingConvention::AArch64,
            format: "ELF64".to_string(),
            pe_x64_only: false,
            is_64bit: true,
            pointer_size: 8,
            is_big_endian: true,
            ..Default::default()
        };
        sync_preview_cspec(&mut options);
        let namer = RegisterNamer::from_options(&options);
        assert_eq!(namer.hw_name_at(0x4004, 4).as_deref(), Some("w0"));
        assert_eq!(
            namer.register_name_with_param_owned(0x4004, 4),
            Some(("param_1".to_string(), Some(0)))
        );
    }

    #[test]
    fn cspec_prototype_registers_resolve_in_register_model() {
        use crate::apply::{default_cspec_pair, sleigh_languages_root};
        use crate::loader::{cspec_path_for_pair, load_cspec_for_pair, load_cspec_path};
        use crate::{CallingConvention, NirRenderOptions};
        use crate::{CspecPentry, CspecPrototype};

        for abi in [
            CallingConvention::WindowsX64,
            CallingConvention::SystemVAmd64,
            CallingConvention::X86_32,
            CallingConvention::AArch64,
            CallingConvention::Arm32,
            CallingConvention::PowerPc32,
            CallingConvention::PowerPc64,
            CallingConvention::LoongArch32,
            CallingConvention::LoongArch64,
            CallingConvention::Mips32,
            CallingConvention::Mips64,
        ] {
            let options = NirRenderOptions {
                calling_convention: abi,
                ..Default::default()
            };
            let Some((lang, comp)) = default_cspec_pair(&options) else {
                continue;
            };
            let model = register_model_for_language(&lang)
                .unwrap_or_else(|| panic!("missing model for {lang}"));
            let model_map = model.to_sla_register_map();
            let root = sleigh_languages_root();
            let resolved = load_cspec_for_pair(&root, &lang, &comp, &model_map)
                .unwrap_or_else(|| panic!("cspec resolution failed for {lang}/{comp}"));
            let proto = resolved.default_proto.as_ref().expect("default proto");
            assert!(
                !proto.int_param_offsets.is_empty() || abi == CallingConvention::X86_32,
                "expected int params for {abi:?} ({lang}/{comp})"
            );
            if matches!(
                abi,
                CallingConvention::WindowsX64
                    | CallingConvention::SystemVAmd64
                    | CallingConvention::AArch64
                    | CallingConvention::Arm32
                    | CallingConvention::Mips32
                    | CallingConvention::Mips64
                    | CallingConvention::LoongArch64
            ) {
                assert!(
                    proto.return_offset.is_some(),
                    "expected return offset for {abi:?} ({lang}/{comp})"
                );
            }

            let path = cspec_path_for_pair(&root, &lang, &comp).expect("cspec path");
            let doc = load_cspec_path(&path).expect("cspec doc");
            let raw = doc.default_proto.as_ref().expect("raw default proto");
            let mut missing = Vec::new();
            if let Some(sp) = doc.stackpointer.as_ref() {
                if model.lookup_name(sp).is_none() {
                    missing.push(sp.clone());
                }
            }
            for pentry in raw.input.iter().chain(raw.output.iter()) {
                if let CspecPentry::Register {
                    name,
                    metatype,
                    storage,
                    ..
                } = pentry
                {
                    if metatype.as_deref() == Some("float")
                        || storage.as_deref() == Some("hiddenret")
                    {
                        continue;
                    }
                    if model.lookup_name(name).is_none() {
                        missing.push(name.clone());
                    }
                }
            }
            assert!(
                missing.is_empty(),
                "unresolved int-proto register names for {abi:?} ({lang}/{comp}): {missing:?}"
            );
        }
    }
}

#[cfg(test)]
mod preparation_cache_tests {
    use super::*;
    use std::sync::{
        Barrier,
        atomic::{AtomicUsize, Ordering},
    };

    #[test]
    fn model_slot_constructs_once_for_concurrent_cold_reads() {
        let slot = RegisterModelSlot::default();
        let barrier = Barrier::new(8);
        let builds = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        slot.get_or_build(|| {
                            builds.fetch_add(1, Ordering::SeqCst);
                            Some(Arc::new(RegisterModel::build_from_parsed(&[])))
                        })
                        .unwrap()
                    })
                })
                .collect();
            let models: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
            assert!(models.iter().all(|m| Arc::ptr_eq(m, &models[0])));
        });
        assert_eq!(builds.load(Ordering::SeqCst), 1);
        assert!(
            slot.get_or_build(|| panic!("warm read must not rebuild"))
                .is_some()
        );
    }

    #[test]
    fn failed_language_lookup_does_not_retain_an_empty_slot() {
        let language = "unregistered:preparation-cache-test";
        assert!(register_model_for_language(language).is_none());
        assert!(!model_cache().read().unwrap().contains_key(language));
        assert!(register_model_for_language(language).is_none());
    }

    #[test]
    fn model_slot_retries_failures_and_other_languages_remain_independent() {
        let slot = RegisterModelSlot::default();
        assert!(slot.get_or_build(|| None).is_none());
        assert!(slot.model.get().is_none());
        let model = slot
            .get_or_build(|| Some(Arc::new(RegisterModel::build_from_parsed(&[]))))
            .unwrap();
        assert!(Arc::ptr_eq(&model, &slot.get_or_build(|| None).unwrap()));
        let other = RegisterModelSlot::default();
        let _guard = slot.construction.lock().unwrap();
        assert!(
            other
                .get_or_build(|| Some(Arc::new(RegisterModel::build_from_parsed(&[]))))
                .is_some()
        );
        assert!(slot.get_or_build(|| None).is_some());
    }

    #[test]
    fn group_sla_map_by_offset_orders_variants_by_size_then_name() {
        let mut map = HashMap::default();
        map.insert((0x00, 8), "rax".to_string());
        map.insert((0x00, 1), "al".to_string());
        map.insert((0x00, 4), "eax".to_string());
        map.insert((0x00, 2), "ax".to_string());
        let grouped = group_sla_map_by_offset(&map);
        let sizes: Vec<u32> = grouped[&0x00].iter().map(|(sz, _)| *sz).collect();
        assert_eq!(sizes, vec![1, 2, 4, 8]);
    }

    #[test]
    fn low_gpr_names_follow_each_abis_slot_stride() {
        // x86-64 slots are 8 bytes apart.
        for abi in [
            CallingConvention::WindowsX64,
            CallingConvention::SystemVAmd64,
        ] {
            assert_eq!(x86_64_low_gpr_name(abi, 0x08, 4).as_deref(), Some("ecx"));
            assert_eq!(x86_64_low_gpr_name(abi, 0x10, 4).as_deref(), Some("edx"));
            assert_eq!(x86_64_low_gpr_name(abi, 0x80, 4).as_deref(), Some("r8d"));
            // 0x04 is the high half of RAX, not ECX.
            assert_eq!(x86_64_low_gpr_name(abi, 0x04, 4), None);
            assert_eq!(x86_ia32_low_gpr_name(abi, 0x08, 4), None);
        }
        // IA-32 slots are 4 bytes apart.
        let abi = CallingConvention::X86_32;
        assert_eq!(x86_ia32_low_gpr_name(abi, 0x04, 4).as_deref(), Some("ecx"));
        assert_eq!(x86_ia32_low_gpr_name(abi, 0x08, 4).as_deref(), Some("edx"));
        assert_eq!(x86_64_low_gpr_name(abi, 0x08, 4), None);
    }

    #[test]
    fn detect_return_target_deterministically_prefers_lr_over_r31() {
        let mut by_offset = HashMap::default();
        by_offset.insert((0x7c, 4), "r31".to_string());
        by_offset.insert((0x1008, 4), "lr".to_string());
        assert_eq!(detect_return_target(&by_offset), Some((0x1008, 4)));
    }

    #[test]
    fn aarch64_pc_at_offset_zero_is_not_misnamed_as_x0_param() {
        let mut options = crate::NirRenderOptions {
            calling_convention: CallingConvention::AArch64,
            format: "ELF64".to_string(),
            is_64bit: true,
            pointer_size: 8,
            ..Default::default()
        };
        crate::test_maps::sync_preview_cspec(&mut options);
        let namer = RegisterNamer::from_options(&options);
        assert_eq!(namer.hw_name_at(0x00, 8).as_deref(), Some("pc"));
        assert_eq!(
            namer.register_name_with_param_owned(0x00, 8),
            Some(("pc".to_string(), None))
        );
        assert_eq!(namer.hw_name_at(0x4000, 8).as_deref(), Some("x0"));
        assert_eq!(
            namer.register_name_with_param_owned(0x4000, 8),
            Some(("param_1".to_string(), Some(0)))
        );
    }

    #[test]
    fn powerpc64_resolves_4byte_segment_registers_and_low_gpr_halves() {
        let mut options = crate::NirRenderOptions {
            calling_convention: CallingConvention::PowerPc64,
            format: "ELF64".to_string(),
            is_64bit: true,
            is_big_endian: true,
            pointer_size: 8,
            ..Default::default()
        };
        crate::test_maps::sync_preview_cspec(&mut options);
        let namer = RegisterNamer::from_options(&options);
        assert_eq!(namer.hw_name_at(0x800, 4).as_deref(), Some("sr0"));
        assert_eq!(namer.hw_name_at(0x804, 4).as_deref(), Some("sr1"));
        assert_eq!(namer.hw_name_at(0x1c, 4).as_deref(), Some("r3"));
    }

    #[test]
    fn x86_64_ch_and_dh_map_to_rcx_and_rdx_param_slots() {
        for (abi, expected_ch, expected_dh) in [
            (CallingConvention::WindowsX64, Some(0), Some(1)),
            (CallingConvention::SystemVAmd64, Some(3), Some(2)),
        ] {
            let mut options = crate::NirRenderOptions {
                calling_convention: abi,
                format: if abi == CallingConvention::WindowsX64 {
                    "PE".to_string()
                } else {
                    "ELF64".to_string()
                },
                is_64bit: true,
                pointer_size: 8,
                ..Default::default()
            };
            crate::test_maps::sync_preview_cspec(&mut options);
            let namer = RegisterNamer::from_options(&options);
            assert_eq!(namer.hw_name_at(0x09, 1).as_deref(), Some("ch"));
            assert_eq!(namer.hw_name_at(0x11, 1).as_deref(), Some("dh"));
            assert_eq!(
                namer.register_name_with_param_owned(0x09, 1),
                Some(("ch".to_string(), expected_ch))
            );
            assert_eq!(
                namer.register_name_with_param_owned(0x11, 1),
                Some(("dh".to_string(), expected_dh))
            );
            // AH belongs to RAX (not a parameter on either Win64 or SysV)
            assert_eq!(
                namer.register_name_with_param_owned(0x01, 1),
                Some(("ah".to_string(), None))
            );
        }
    }

    #[test]
    fn big_endian_ebpf_subregisters_resolve_to_containing_gpr_lowercase() {
        let mut options = crate::NirRenderOptions {
            is_64bit: true,
            is_big_endian: true,
            pointer_size: 8,
            calling_convention: CallingConvention::Generic,
            ..Default::default()
        };
        assert!(super::apply_register_model_for_language(
            &mut options,
            "eBPF:BE:64:default"
        ));
        let namer = RegisterNamer::from_options(&options);
        // R1 is at 0x08..0x10 and R2 is at 0x10..0x18; on big-endian the 32-bit
        // low halves live at offset +4 (0x0c and 0x14).
        assert_eq!(namer.hw_name_at(0x0c, 4).as_deref(), Some("r1"));
        assert_eq!(namer.hw_name_at(0x14, 4).as_deref(), Some("r2"));
    }

    #[test]
    fn generic_abi_without_model_maps_param_offsets_to_param_names() {
        let mut sla = std::collections::HashMap::new();
        sla.insert((0x50, 8), "A0".to_string());
        sla.insert((0x58, 8), "A1".to_string());
        let options = crate::NirRenderOptions {
            is_64bit: true,
            pointer_size: 8,
            calling_convention: CallingConvention::Generic,
            cspec_param_offsets: Some(vec![0x50, 0x58]),
            sla_register_map: Some(sla),
            ..Default::default()
        };
        let namer = RegisterNamer::from_options(&options);
        assert_eq!(
            namer.register_name_with_param_owned(0x50, 8),
            Some(("param_1".to_string(), Some(0)))
        );
        assert_eq!(
            namer.register_name_with_param_owned(0x58, 8),
            Some(("param_2".to_string(), Some(1)))
        );
    }

    #[test]
    fn promoted_non_x86_languages_resolve_native_registers_without_x86_leaks() {
        use fission_core::architecture::BinaryLoadSpec;
        use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder};

        for (lang_id, is_64bit, expected_reg) in [
            ("s390x:BE:64:default", true, "r2"),
            ("21264:LE:64:unix", true, "v0"),
            ("MicroBlaze:BE:32:default", false, "r3"),
            ("nios2:LE:32:R1", false, "r2"),
            ("RX:LE:32:RXv3", false, "r1"),
            ("Allegrex:LE:32:default", false, "v0"),
        ] {
            let load_spec = BinaryLoadSpec::new("ELF", 0, lang_id, "default", "test");
            let binary = LoadedBinaryBuilder::new("sample.elf".into(), DataBuffer::Heap(vec![]))
                .format("ELF")
                .is_64bit(is_64bit)
                .arch_spec(lang_id)
                .load_spec(load_spec)
                .build()
                .expect("binary");
            let options = crate::seed_nir_render_options(&binary);
            assert_eq!(options.calling_convention, CallingConvention::Generic);
            assert_eq!(options.language_id.as_deref(), Some(lang_id));
            assert!(
                options.sla_register_map.is_some(),
                "{lang_id} missing sla_register_map"
            );

            let namer = RegisterNamer::from_options(&options);
            let ret_off = namer
                .return_offset
                .unwrap_or_else(|| panic!("{lang_id} missing cspec_return_offset"));
            let ret_name = namer
                .hw_name_at(ret_off, options.pointer_size)
                .unwrap_or_else(|| {
                    panic!("{lang_id} missing return register name at {ret_off:#x}")
                });
            assert_eq!(ret_name, expected_reg, "{lang_id}");

            // Non-x86 architectures must never map x86 unique-space aliases (RAX/RBX/RDX).
            let x86_unique = Varnode {
                space_id: UNIQUE_SPACE_ID,
                offset: X86_REG_BASE,
                size: options.pointer_size,
                is_constant: false,
                constant_val: 0,
            };
            assert_eq!(namer.hw_name(&x86_unique), None, "{lang_id}");
            for reg_name in namer
                .sla_map
                .as_ref()
                .expect("sla_map")
                .values()
                .map(|v| v.to_ascii_lowercase())
            {
                assert!(
                    !matches!(
                        reg_name.as_str(),
                        "rax" | "rbx" | "rcx" | "rdx" | "eax" | "ebx" | "ecx" | "edx"
                    ),
                    "{lang_id} leaked x86 reg {reg_name}"
                );
            }
        }
    }
}
