//! Emulated unpacking: run a packed image's stub in the emulator until it
//! transfers control into a previously written, originally mapped page, then
//! dump the image and return the observed import slots.
//!
//! This module is the emulator half only. It never builds a file and never
//! mutates loader facts; the CLI hands the typed [`EmulatedUnpackResult`] to
//! `fission_loader::loader::packers::derived_from_emulated`.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use crate::core::{Emulator, RunOutcome};
use crate::os::vfs::HostFiles;
use crate::os::windows::imports::{bare_api_name, import_dll};
use crate::pcode::page_map::{GuestMapping, PAGE_MASK, PAGE_SIZE};
use fission_loader::loader::packers::MAX_IMPORT_NAME_LEN;

pub use fission_loader::loader::packers::{
    EMULATED_UNPACK_SCHEMA_VERSION, EmulatedRegion, EmulatedUnpackResult, ObservedImport,
    OepEvidence,
};

/// Budgets for one emulated unpack run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnpackLimits {
    pub max_instructions: u64,
    pub max_wall_clock: Duration,
    /// Cap on the sum of all guest mappings.
    pub max_guest_memory: u64,
    /// Cap on the total bytes of dumped image regions.
    pub max_dump_bytes: u64,
    /// Bound on nested stub layers accepted while an earlier executable
    /// section is still undirtied.
    pub max_layers: u32,
}

impl Default for UnpackLimits {
    fn default() -> Self {
        Self {
            max_instructions: 200_000_000,
            max_wall_clock: Duration::from_secs(30),
            max_guest_memory: 1 << 30,
            max_dump_bytes: 256 << 20,
            max_layers: 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnpackBudgetKind {
    Instructions,
    WallClock,
    GuestMemory,
    DumpBytes,
    Layers,
}

impl UnpackBudgetKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Instructions => "instructions",
            Self::WallClock => "wall_clock",
            Self::GuestMemory => "guest_memory",
            Self::DumpBytes => "dump_bytes",
            Self::Layers => "layers",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EmulatedUnpackError {
    #[error(
        "emulated unpack budget exhausted ({kind}: limit {limit}, observed {observed}; \
         {instructions_executed} instructions executed)"
    )]
    BudgetExhausted {
        kind: String,
        limit: u64,
        observed: u64,
        instructions_executed: u64,
    },
    #[error(
        "emulated unpack reached no OEP candidate after {instructions_executed} instructions \
         ({dirty_pages} dirty page(s)): {detail}"
    )]
    NoOepCandidate {
        instructions_executed: u64,
        dirty_pages: u64,
        detail: String,
    },
    #[error("emulated unpack failed: {0}")]
    RunFailed(String),
}

/// Import slots remembered from guest stores, beyond the image's own.
const MAX_IMPORT_SLOTS: usize = 1 << 16;

/// Per-run state installed on the emulator while an emulated unpack drives it.
pub(crate) struct UnpackRunState {
    /// Non-anonymous mappings at load: the packed image itself.
    pub image_mappings: Vec<GuestMapping>,
    /// Section (or mapping) range that contains the entry stub.
    pub entry_section: Option<(u64, u64)>,
    pub entry_mapping: Option<(u64, u64)>,
    /// Executable section ranges excluding the entry stub section.
    pub executable_sections: Vec<(u64, u64)>,
    /// Sections accepted as nested unpacker stages; execution inside them is
    /// still stub code, not an OEP candidate.
    pub deferred_sections: Vec<(u64, u64)>,
    pub max_layers: u32,
    pub layers: u32,
    pub magic_range: (u64, u64),
    pub pointer_size: u8,
    pub max_guest_memory: u64,
    pub dirty_pages: BTreeSet<u64>,
    /// Pages reached as OEP candidates that the still-live ELF header did not
    /// name as the entry (stub trampolines); treated as stub code afterwards.
    pub stub_pages: BTreeSet<u64>,
    /// Pages executed before any write to them: code the loader mapped or the
    /// stub generated into a fresh mapping, never decompressed payload.
    pub stub_exec_pages: BTreeSet<u64>,
    /// Export stub address to trampoline: other names for a trampoline that
    /// a stub may store.
    pub export_stubs: BTreeMap<u64, u64>,
    /// Slots the guest stored an API pointer into. What they hold at the end
    /// decides whether they are imports.
    pub import_slots: BTreeSet<u64>,
    pub import_slots_dropped: bool,
    pub last_block_entry: u64,
    pub last_exit_fallthrough: bool,
    pub last_exit_was_call: bool,
    pub oep: Option<u64>,
    pub oep_from: u64,
    pub dirty_pages_at_oep: u64,
    pub exceeded: Option<(UnpackBudgetKind, u64, u64)>,
}

impl UnpackRunState {
    fn page_is_in_mappings(mappings: &[GuestMapping], page: u64) -> bool {
        mappings.iter().any(|m| page >= m.start && page < m.end)
    }

    /// The trampoline `value` stands for, if it is an API pointer.
    fn trampoline_for(&self, value: u64) -> Option<u64> {
        if value >= self.magic_range.0 && value < self.magic_range.1 {
            Some(value)
        } else {
            self.export_stubs.get(&value).copied()
        }
    }

    fn is_image_page(&self, page: u64) -> bool {
        Self::page_is_in_mappings(&self.image_mappings, page)
    }

    fn is_deferred_stage_address(&self, addr: u64) -> bool {
        self.deferred_sections
            .iter()
            .any(|(start, end)| addr >= *start && addr < *end)
    }

    fn has_earlier_undirtied_executable_section(&self, page: u64) -> bool {
        has_earlier_undirtied_executable_section(page, &self.executable_sections, &self.dirty_pages)
    }

    fn is_stub_page(&self, addr: u64) -> bool {
        let page = addr & PAGE_MASK;
        if self.stub_pages.contains(&page)
            || self.stub_exec_pages.contains(&page)
            || self.is_deferred_stage_address(addr)
        {
            return true;
        }
        if let Some((start, end)) = self.entry_section {
            if addr >= start && addr < end {
                return true;
            }
            // A stub stage mapped elsewhere (UPX's memfd decompressor) is still
            // stub code, not the original program.
            return !self.is_image_page(addr & PAGE_MASK);
        }
        self.entry_mapping
            .is_some_and(|(start, end)| addr >= start && addr < end)
            || !self.is_image_page(addr & PAGE_MASK)
    }

    fn is_non_stub_page(&self, page: u64) -> bool {
        if let Some((start, end)) = self.entry_section {
            let section_start = start & PAGE_MASK;
            let section_end = end.saturating_add(PAGE_SIZE - 1) & PAGE_MASK;
            return !(page >= section_start && page < section_end);
        }
        self.entry_mapping
            .is_none_or(|(start, end)| page < start || page >= end)
    }

    fn note_write(&mut self, addr: u64, size: u32, value: u64) {
        if size == 0 {
            return;
        }
        let start = addr & PAGE_MASK;
        let end = addr.saturating_add(u64::from(size));
        let mut page = start;
        while page < end {
            self.dirty_pages.insert(page);
            page = page.saturating_add(PAGE_SIZE);
            if page == u64::MAX {
                break;
            }
        }
        let ptr = u64::from(self.pointer_size);
        if u64::from(size) == ptr
            && self.trampoline_for(value).is_some()
            && self.is_image_page(addr & PAGE_MASK)
        {
            if self.import_slots.len() < MAX_IMPORT_SLOTS {
                self.import_slots.insert(addr);
            } else if !self.import_slots.contains(&addr) {
                self.import_slots_dropped = true;
            }
        }
    }
}

/// Whether a transfer candidate lies in a later executable section while an
/// earlier executable section still has no dirty page (the usual shape of a
/// multi-stage packer jumping into a freshly decrypted bootstrap stage before
/// the original program section exists in memory).
fn has_earlier_undirtied_executable_section(
    page: u64,
    executable_sections: &[(u64, u64)],
    dirty_pages: &BTreeSet<u64>,
) -> bool {
    executable_sections.iter().any(|(start, end)| {
        let start_page = start & PAGE_MASK;
        let end_page = end.saturating_add(PAGE_SIZE - 1) & PAGE_MASK;
        if start_page >= page {
            return false;
        }
        dirty_pages.range(start_page..end_page).next().is_none()
    })
}

impl Emulator {
    /// Called at the top of every translation block while an emulated unpack
    /// is active. Returns true when the run must stop: either the OEP
    /// candidate was reached or the guest-memory budget was exceeded.
    pub(crate) fn unpack_block_entry_stop(&mut self) -> bool {
        if self.unpack_tracker.is_none() {
            return false;
        }
        let mapped: u64 = self
            .state
            .page_map
            .mappings()
            .iter()
            .fold(0u64, |acc, m| acc.saturating_add(m.len()));
        let pc = self.pc;
        let Some(tracker) = self.unpack_tracker.as_mut() else {
            return false;
        };
        if mapped > tracker.max_guest_memory {
            tracker.exceeded = Some((
                UnpackBudgetKind::GuestMemory,
                tracker.max_guest_memory,
                mapped,
            ));
            self.halt_requested = true;
            return true;
        }
        let page = pc & PAGE_MASK;
        if !tracker.dirty_pages.contains(&page) {
            tracker.stub_exec_pages.insert(page);
        }
        let candidate = tracker.dirty_pages.contains(&page)
            && tracker.is_image_page(page)
            && tracker.is_non_stub_page(page)
            && !tracker.stub_pages.contains(&page)
            && !tracker.is_deferred_stage_address(pc)
            && !tracker.last_exit_fallthrough
            && !tracker.last_exit_was_call
            && tracker.is_stub_page(tracker.last_block_entry)
            && pc != self.binary.inner().entry_point;
        if !candidate {
            return false;
        }
        // A multi-stage packer often jumps into a freshly decrypted stage in a
        // later section while an earlier executable section (usually the
        // original program's code) is still untouched. Treat that transfer as
        // another bounded stub layer so the bootstrap page is not reported as
        // OEP; once the earlier section is written, its transfer is accepted.
        if tracker.has_earlier_undirtied_executable_section(page) {
            if tracker.layers >= tracker.max_layers {
                tracker.exceeded = Some((
                    UnpackBudgetKind::Layers,
                    u64::from(tracker.max_layers),
                    u64::from(tracker.layers.saturating_add(1)),
                ));
                self.halt_requested = true;
                return true;
            }
            if let Some(section) = tracker
                .executable_sections
                .iter()
                .copied()
                .find(|(start, end)| pc >= *start && pc < *end)
            {
                tracker.deferred_sections.push(section);
            }
            tracker.stub_pages.insert(page);
            tracker.layers = tracker.layers.saturating_add(1);
            return false;
        }
        // A restored ELF header names the original entry point; a transfer
        // elsewhere (for example into a freshly written stub trampoline) is
        // still stub code, not the program entry.
        let header_entry = self.unpack_elf_header_entry_hint();
        if let Some(expected) = header_entry
            && expected != pc
        {
            let Some(tracker) = self.unpack_tracker.as_mut() else {
                return false;
            };
            tracker.stub_pages.insert(page);
            return false;
        }
        let Some(tracker) = self.unpack_tracker.as_mut() else {
            return false;
        };
        tracker.oep = Some(pc);
        tracker.oep_from = tracker.last_block_entry;
        tracker.dirty_pages_at_oep = tracker.dirty_pages.len() as u64;
        self.halt_requested = true;
        true
    }

    /// If the original ELF header has been decompressed into the image at the
    /// load base, return its `e_entry` when it names a different entry than
    /// the packed stub's.
    fn unpack_elf_header_entry_hint(&mut self) -> Option<u64> {
        let base = self.binary.inner().image_base;
        let ram = self.state.ram_space();
        let ident = self.state.read_space_readonly(ram, base, 64).ok()?;
        if ident.len() < 64 || &ident[..4] != b"\x7fELF" {
            return None;
        }
        let entry = match ident[4] {
            1 => u64::from(u32::from_le_bytes(ident[0x18..0x1c].try_into().ok()?)),
            2 => u64::from_le_bytes(ident[0x18..0x20].try_into().ok()?),
            _ => return None,
        };
        if entry == self.binary.inner().entry_point {
            return None;
        }
        let in_image = self
            .unpack_tracker
            .as_ref()
            .is_some_and(|t| t.image_mappings.iter().any(|m| m.contains(entry)));
        in_image.then_some(entry)
    }

    pub(crate) fn unpack_note_block_exit(
        &mut self,
        entry_pc: u64,
        was_fallthrough: bool,
        exited_via_call: bool,
    ) {
        if let Some(tracker) = self.unpack_tracker.as_mut() {
            tracker.last_block_entry = entry_pc;
            tracker.last_exit_fallthrough = was_fallthrough;
            tracker.last_exit_was_call = exited_via_call;
        }
    }

    pub(crate) fn unpack_note_mem_write(&mut self, addr: u64, size: u32, value: u64) {
        if let Some(tracker) = self.unpack_tracker.as_mut() {
            tracker.note_write(addr, size, value);
        }
    }
}

/// Drive `emu` like `run`, stopping before the first control transfer into a
/// dirty, originally mapped page outside the entry stub's section/mapping.
pub fn emulate_unpack(
    emu: &mut Emulator,
    limits: &UnpackLimits,
) -> Result<EmulatedUnpackResult, EmulatedUnpackError> {
    ensure_not_already_running(emu)?;

    let initial_mappings: Vec<GuestMapping> = emu.state.page_map.mappings().to_vec();
    let image_base = emu.binary.inner().image_base;
    let image_extent_end = emu
        .binary
        .sections
        .iter()
        .map(|sec| {
            sec.virtual_address
                .saturating_add(sec.virtual_size.max(sec.file_size))
        })
        .max()
        .filter(|end| *end > image_base);
    let image_mappings: Vec<GuestMapping> = initial_mappings
        .iter()
        .filter(|m| {
            !m.anon && image_extent_end.is_none_or(|end| m.start >= image_base && m.start < end)
        })
        .cloned()
        .collect();
    let entry = emu.pc;
    let entry_mapping = initial_mappings
        .iter()
        .find(|m| m.contains(entry))
        .map(|m| (m.start, m.end));
    let entry_section = emu.binary.sections.iter().find_map(|sec| {
        let len = sec.virtual_size.max(sec.file_size);
        if len == 0 {
            return None;
        }
        let end = sec.virtual_address.saturating_add(len);
        (entry >= sec.virtual_address && entry < end).then_some((sec.virtual_address, end))
    });
    let mut executable_sections: Vec<(u64, u64)> = emu
        .binary
        .sections
        .iter()
        .filter_map(|sec| {
            if !sec.is_executable {
                return None;
            }
            let len = sec.virtual_size.max(sec.file_size);
            if len == 0 {
                return None;
            }
            let end = sec.virtual_address.saturating_add(len);
            if entry_section
                .is_some_and(|(start, entry_end)| sec.virtual_address == start && end == entry_end)
            {
                return None;
            }
            Some((sec.virtual_address, end))
        })
        .collect();
    executable_sections.sort_unstable();

    let export_stubs = emu
        .os
        .prepare_emulated_unpack(&mut emu.state, &emu.binary)
        .map_err(|e| EmulatedUnpackError::RunFailed(format!("prepare image: {e:#}")))?;
    let pointer_size = u8::from(emu.binary.inner().is_64bit) * 4 + 4;
    let loaded_imports = loaded_imports(emu, &image_mappings, pointer_size);

    // The budgets and the host policy are this run's; the caller's come back.
    let callers = (emu.max_inst, emu.deadline, emu.vfs.host_files);
    let started = Instant::now();
    let own_deadline = started
        .checked_add(limits.max_wall_clock)
        .unwrap_or(started);
    let deadline = emu
        .deadline
        .map_or(own_deadline, |existing| existing.min(own_deadline));
    let max_inst = match emu.max_inst {
        Some(existing) => existing.min(limits.max_instructions),
        None => limits.max_instructions,
    };
    emu.max_inst = Some(max_inst);
    emu.deadline = Some(deadline);
    // The stub is untrusted: it sees only the files the caller seeded.
    emu.vfs.host_files = HostFiles::Deny;
    emu.halt_requested = false;
    emu.unpack_tracker = Some(UnpackRunState {
        image_mappings,
        entry_section,
        entry_mapping,
        executable_sections,
        deferred_sections: Vec::new(),
        max_layers: limits.max_layers.max(1),
        layers: 1,
        magic_range: emu.os.magic_range(),
        pointer_size,
        max_guest_memory: limits.max_guest_memory,
        dirty_pages: BTreeSet::new(),
        stub_pages: BTreeSet::new(),
        stub_exec_pages: BTreeSet::new(),
        export_stubs,
        import_slots: BTreeSet::new(),
        import_slots_dropped: false,
        last_block_entry: entry,
        last_exit_fallthrough: true,
        last_exit_was_call: false,
        oep: None,
        oep_from: 0,
        dirty_pages_at_oep: 0,
        exceeded: None,
    });
    emu.recompute_observe_mask();

    let outcome = emu.resume();
    (emu.max_inst, emu.deadline, emu.vfs.host_files) = callers;
    let tracker = emu
        .unpack_tracker
        .take()
        .expect("unpack tracker installed before run");
    emu.recompute_observe_mask();

    if let Some((kind, limit, observed)) = tracker.exceeded {
        return Err(EmulatedUnpackError::BudgetExhausted {
            kind: kind.as_str().to_string(),
            limit,
            observed,
            instructions_executed: emu.inst_count,
        });
    }
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(error) => {
            return Err(EmulatedUnpackError::RunFailed(format!("{error:#}")));
        }
    };
    let Some(oep) = tracker.oep else {
        return Err(match outcome {
            RunOutcome::HitBudget => EmulatedUnpackError::BudgetExhausted {
                kind: UnpackBudgetKind::Instructions.as_str().to_string(),
                limit: max_inst,
                observed: emu.inst_count,
                instructions_executed: emu.inst_count,
            },
            RunOutcome::Interrupted if Instant::now() >= deadline => {
                EmulatedUnpackError::BudgetExhausted {
                    kind: UnpackBudgetKind::WallClock.as_str().to_string(),
                    limit: limits.max_wall_clock.as_millis() as u64,
                    observed: limits.max_wall_clock.as_millis() as u64,
                    instructions_executed: emu.inst_count,
                }
            }
            other => EmulatedUnpackError::NoOepCandidate {
                instructions_executed: emu.inst_count,
                dirty_pages: tracker.dirty_pages.len() as u64,
                detail: format!("run ended with {other:?}"),
            },
        });
    };

    let total_dump: u64 = tracker
        .image_mappings
        .iter()
        .fold(0u64, |acc, m| acc.saturating_add(m.len()));
    if total_dump > limits.max_dump_bytes {
        return Err(EmulatedUnpackError::BudgetExhausted {
            kind: UnpackBudgetKind::DumpBytes.as_str().to_string(),
            limit: limits.max_dump_bytes,
            observed: total_dump,
            instructions_executed: emu.inst_count,
        });
    }

    let mut limitations = Vec::new();
    let mut mappings = tracker.image_mappings.clone();
    mappings.sort_by_key(|m| m.start);
    let ram = emu.state.ram_space();
    let mut regions = Vec::with_capacity(mappings.len());
    for mapping in &mappings {
        let len =
            usize::try_from(mapping.len()).map_err(|_| EmulatedUnpackError::BudgetExhausted {
                kind: UnpackBudgetKind::DumpBytes.as_str().to_string(),
                limit: limits.max_dump_bytes,
                observed: mapping.len(),
                instructions_executed: emu.inst_count,
            })?;
        let bytes = emu
            .state
            .read_space_readonly(ram, mapping.start, len)
            .map_err(|e| EmulatedUnpackError::RunFailed(format!("dump region: {e}")))?;
        let prot = emu
            .state
            .page_map
            .page_flags(mapping.start)
            .unwrap_or(mapping.prot);
        regions.push(EmulatedRegion {
            start: mapping.start,
            len: mapping.len(),
            prot,
            bytes,
        });
    }
    if tracker
        .dirty_pages
        .iter()
        .any(|page| !mappings.iter().any(|m| *page >= m.start && *page < m.end))
    {
        limitations.push(
            "emulated dump: writes outside the originally mapped image (heap/stack or newly allocated pages) were not dumped"
                .to_string(),
        );
    }

    // An import is what a slot holds at the end: the loader's own slots that
    // the stub left alone, and slots it stored an API pointer into that still
    // hold one.
    let mut slots = tracker.import_slots.clone();
    slots.extend(loaded_imports.keys());
    let mut imports = Vec::with_capacity(slots.len());
    let mut unresolved = 0u64;
    let mut over_long = 0u64;
    for slot in slots {
        let Some(value) = read_slot(emu, slot, pointer_size) else {
            continue;
        };
        let import = match loaded_imports.get(&slot) {
            Some(loaded) if loaded.value == value => Cow::Borrowed(&loaded.import),
            _ => {
                // Anything else in the slot means it was reused for data.
                let Some(magic) = tracker.trampoline_for(value) else {
                    continue;
                };
                let (module, symbol) = emu
                    .os
                    .describe_import_stub(&emu.binary, magic)
                    .unwrap_or_else(|| {
                        unresolved += 1;
                        (None, format!("Unknown@0x{magic:X}"))
                    });
                Cow::Owned(ObservedImport {
                    slot_address: slot,
                    symbol,
                    module,
                })
            }
        };
        // The guest names these, and every slot keeps its own copy.
        if import.names_fit() {
            imports.push(import.into_owned());
        } else {
            over_long += 1;
        }
    }
    if over_long > 0 {
        limitations.push(format!(
            "emulated unpack: {over_long} import slot(s) named longer than {MAX_IMPORT_NAME_LEN} bytes were not recorded"
        ));
    }
    if unresolved > 0 {
        limitations.push(format!(
            "emulated unpack: {unresolved} import slot write(s) could not be resolved to a symbol"
        ));
    }
    if tracker.import_slots_dropped {
        limitations.push(format!(
            "emulated unpack: more than {MAX_IMPORT_SLOTS} import slot writes; the rest were not recorded"
        ));
    }

    Ok(EmulatedUnpackResult {
        schema_version: EMULATED_UNPACK_SCHEMA_VERSION,
        oep,
        oep_evidence: OepEvidence {
            transfer_from: tracker.oep_from,
            target: oep,
            dirty_pages: tracker.dirty_pages_at_oep,
            layers: tracker.layers,
        },
        regions,
        imports,
        instructions_executed: emu.inst_count,
        limitations,
    })
}

/// An import slot as the loader left it.
struct LoadedImport {
    value: u64,
    import: ObservedImport,
}

fn read_slot(emu: &Emulator, slot: u64, pointer_size: u8) -> Option<u64> {
    let ram = emu.state.ram_space();
    let bytes = emu
        .state
        .read_space_readonly(ram, slot, usize::from(pointer_size))
        .ok()?;
    let mut value = [0u8; 8];
    value.get_mut(..bytes.len())?.copy_from_slice(&bytes);
    Some(u64::from_le_bytes(value))
}

/// The PE image's import slots and what each holds before the stub runs.
fn loaded_imports(
    emu: &Emulator,
    image_mappings: &[GuestMapping],
    pointer_size: u8,
) -> BTreeMap<u64, LoadedImport> {
    if emu.binary.format != "PE" {
        return BTreeMap::new();
    }
    emu.binary
        .inner()
        .iat_symbols
        .iter()
        .filter(|(slot, _)| image_mappings.iter().any(|m| m.contains(**slot)))
        .filter_map(|(&slot, name)| {
            Some((
                slot,
                LoadedImport {
                    value: read_slot(emu, slot, pointer_size)?,
                    import: ObservedImport {
                        slot_address: slot,
                        symbol: bare_api_name(name),
                        module: import_dll(name).map(str::to_string),
                    },
                },
            ))
        })
        .collect()
}

fn ensure_not_already_running(emu: &Emulator) -> Result<(), EmulatedUnpackError> {
    if emu.unpack_tracker.is_some() {
        return Err(EmulatedUnpackError::RunFailed(
            "an emulated unpack is already active on this emulator".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stub_that_never_reaches_an_oep_exhausts_the_instruction_budget() {
        let path =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/self_loop_jmp.elf");
        let binary = fission_loader::loader::LoadedBinary::from_file(&path).expect("load fixture");
        let mut state = crate::pcode::state::MachineState::new();
        let info = crate::os::linux::loader::load_elf(&mut state, &binary).expect("load elf");
        let load_spec = binary.load_spec().expect("load spec").clone();
        let sleigh =
            fission_sleigh::runtime::RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(
                &load_spec,
            )
            .expect("frontend")
            .into_iter()
            .next()
            .expect("sleigh");
        let arch = crate::arch::ArchInfo::from_language_id(
            load_spec.pair.language_id.as_str(),
            Some(&binary),
        )
        .expect("arch");
        let mut emu = crate::core::Emulator::new(
            state,
            binary,
            sleigh,
            arch,
            Box::new(crate::os::LinuxEnv::new()),
        )
        .expect("emu");
        emu.apply_linux_image(info).expect("image");
        let limits = UnpackLimits {
            max_instructions: 100,
            ..UnpackLimits::default()
        };
        let err = emulate_unpack(&mut emu, &limits).expect_err("no OEP in a self-loop");
        match err {
            EmulatedUnpackError::BudgetExhausted {
                kind,
                limit,
                observed,
                instructions_executed,
            } => {
                assert_eq!(kind, "instructions");
                assert_eq!(limit, 100);
                assert_eq!(observed, 100);
                assert_eq!(instructions_executed, 100);
            }
            other => panic!("expected instruction budget, got {other:?}"),
        }
    }

    #[test]
    fn earlier_executable_sections_defer_bootstrap_transfer_candidates() {
        let sections = vec![
            (0x401000u64, 0x416000u64),
            (0x418000, 0x675000),
            (0x675000, 0x7e4000),
        ];
        let mut dirty = BTreeSet::new();
        dirty.insert(0x675000u64);
        assert!(
            has_earlier_undirtied_executable_section(0x675000, &sections, &dirty),
            "only the later bootstrap page is dirty; earlier executable sections are untouched"
        );

        dirty.insert(0x401000);
        dirty.insert(0x418000);
        assert!(
            !has_earlier_undirtied_executable_section(0x675000, &sections, &dirty),
            "all earlier executable sections have been written"
        );

        let empty_dirty = BTreeSet::new();
        assert!(
            !has_earlier_undirtied_executable_section(0x401000, &sections, &empty_dirty),
            "the earliest executable section is not deferred"
        );
    }
}
