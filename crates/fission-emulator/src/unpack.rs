//! Emulated unpacking: run a packer stub inside the emulator until it is
//! about to execute code it wrote into the loaded image, and return what
//! memory held at that moment.
//!
//! The design is `docs/architecture/PACKED_BINARIES.md` §3. In short:
//!
//! * **Emulator only.** The image is loaded by the same loaders and HLE the
//!   `sandbox` command uses and runs under the JIT. Nothing runs on the host.
//! * **Write-then-execute, by content.** Guest RAM is a persistent map of
//!   copy-on-write pages, so the map as it stood after loading is kept for
//!   free. Before the run loop translates a block it has not compiled, the
//!   [`ExecGate`] compares that page with the page as loaded. A page of the
//!   loaded image whose bytes changed is code the stub wrote: the run stops
//!   before the block executes, and its address is the original entry point.
//!   Code reached outside the loaded image (an allocation, the stack, a
//!   mapping made after load) is an intermediate layer -- a stub unpacking a
//!   stub -- and is counted against a layer cap.
//! * **Bounded.** Instructions, wall clock, resident guest memory, dumped
//!   bytes and layers each have a budget. Running out of one is
//!   [`EmulatedUnpackError::BudgetExhausted`], never a partial dump.
//! * **Typed boundary.** The result is a [`ProcessDump`], plain data owned by
//!   `fission-loader`, which turns it into a loadable image. The emulator
//!   neither changes loader facts nor builds the image itself.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fission_loader::loader::LoadedBinary;
use fission_loader::loader::packers::{
    DumpFormat, DumpRegion, EmulationEvidence, ImportSymbol, ObservedImport, ProcessDump,
};
use serde::Serialize;

use crate::core::{Emulator, ExecGate, RunOutcome};
use crate::pcode::page_map::{PAGE_MASK, PAGE_SIZE, prot};
use crate::pcode::state::{MachineState, MemoryPage};

/// Limits on one emulated unpacking run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnpackBudget {
    /// Guest instructions, in total.
    pub max_instructions: u64,
    /// Wall-clock time for the run (loading included).
    pub wall_clock: Duration,
    /// Resident guest memory: bytes of pages the guest has touched.
    pub max_guest_bytes: u64,
    /// Bytes of memory the dump may hold.
    pub max_dump_bytes: u64,
    /// Intermediate layers (transfers into generated code outside the image)
    /// before the one into the image.
    pub max_layers: u32,
}

impl Default for UnpackBudget {
    fn default() -> Self {
        Self {
            max_instructions: 500_000_000,
            wall_clock: Duration::from_secs(120),
            max_guest_bytes: 1 << 30,
            max_dump_bytes: 256 << 20,
            max_layers: 8,
        }
    }
}

/// Which [`UnpackBudget`] limit ran out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Budget {
    Instructions,
    WallClock,
    GuestMemory,
    DumpSize,
    Layers,
}

impl std::fmt::Display for Budget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Instructions => "instruction",
            Self::WallClock => "wall-clock",
            Self::GuestMemory => "guest-memory",
            Self::DumpSize => "dump-size",
            Self::Layers => "layer",
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum EmulatedUnpackError {
    /// A budget ran out before the stub transferred into code it wrote into
    /// the image. No dump is produced.
    #[error(
        "{budget} budget exhausted after {instructions} guest instructions and {layers} \
         intermediate layer(s), before any transfer into code written into the image"
    )]
    BudgetExhausted {
        budget: Budget,
        instructions: u64,
        layers: u32,
    },
    /// The guest stopped on its own (exited, halted) without such a transfer.
    #[error(
        "the guest stopped ({reason}) after {instructions} guest instructions without \
         transferring into code written into the image"
    )]
    NoTransfer { reason: String, instructions: u64 },
    #[error("emulated unpacking does not support this input: {0}")]
    Unsupported(String),
    /// The emulator itself failed (an unmapped fetch, an unsupported
    /// instruction, ...).
    #[error("emulation failed after {instructions} guest instructions: {message}")]
    Emulator { message: String, instructions: u64 },
}

/// What an emulated unpacking run produced.
#[derive(Debug, Clone)]
pub struct EmulatedUnpackResult {
    pub dump: ProcessDump,
}

/// Instructions per run slice: between slices the driver checks the memory
/// budget, so a stub that only allocates is stopped too.
const SLICE_INSTRUCTIONS: u64 = 4_000_000;

/// Run `binary`'s entry code in the emulator until it is about to execute
/// code written into its own image, and dump the image.
pub fn emulate_unpack(
    binary: LoadedBinary,
    budget: &UnpackBudget,
) -> Result<EmulatedUnpackResult, EmulatedUnpackError> {
    let started = Instant::now();
    let deadline = started + budget.wall_clock;
    let format = match binary.format.as_str() {
        "PE" => DumpFormat::Pe,
        "ELF" | "ELF32" | "ELF64" => DumpFormat::Elf,
        other => {
            return Err(EmulatedUnpackError::Unsupported(format!(
                "{other} images (only ELF and PE are loaded by the emulator)"
            )));
        }
    };
    let is_64bit = binary.inner().is_64bit;
    let emulator_error = |message: String| EmulatedUnpackError::Emulator {
        message,
        instructions: 0,
    };

    let mut emu = build_emulator(binary, format).map_err(|e| emulator_error(format!("{e:#}")))?;
    if emu.jit.is_none() {
        return Err(EmulatedUnpackError::Unsupported(
            "no JIT for this host; emulated unpacking runs only under the JIT".into(),
        ));
    }

    let shared = Arc::new(Mutex::new(GateState::default()));
    let gate = WriteThenExecGate::new(&emu.state, budget, Arc::clone(&shared));
    let image_ranges = gate.image.clone();
    if image_ranges.is_empty() {
        return Err(EmulatedUnpackError::Unsupported(
            "the loader mapped no image pages".into(),
        ));
    }
    emu.exec_gate = Some(Box::new(gate));
    emu.set_deadline(Some(deadline));

    let exhausted = |budget: Budget, emu: &Emulator, shared: &Mutex<GateState>| {
        EmulatedUnpackError::BudgetExhausted {
            budget,
            instructions: emu.inst_count,
            layers: lock(shared).layers,
        }
    };

    let oep = loop {
        let slice_end = emu
            .inst_count
            .saturating_add(SLICE_INSTRUCTIONS)
            .min(budget.max_instructions);
        emu.max_inst = Some(slice_end);
        let outcome = emu.resume().map_err(|e| EmulatedUnpackError::Emulator {
            message: format!("{e:#}"),
            instructions: emu.inst_count,
        })?;
        match outcome {
            RunOutcome::ExecGate(pc) => {
                // Copied out first: the arms below lock the state again.
                let stop = lock(&shared).stop;
                match stop {
                    Some(GateStop::Oep { pc, page }) => break (pc, page),
                    Some(GateStop::Layers) => {
                        return Err(exhausted(Budget::Layers, &emu, &shared));
                    }
                    Some(GateStop::GuestMemory) => {
                        return Err(exhausted(Budget::GuestMemory, &emu, &shared));
                    }
                    None => {
                        return Err(EmulatedUnpackError::Emulator {
                            message: format!("the run stopped at {pc:#x} with no gate decision"),
                            instructions: emu.inst_count,
                        });
                    }
                }
            }
            RunOutcome::HitBudget => {
                if emu.inst_count >= budget.max_instructions {
                    return Err(exhausted(Budget::Instructions, &emu, &shared));
                }
                if resident_bytes(&emu.state) > budget.max_guest_bytes {
                    return Err(exhausted(Budget::GuestMemory, &emu, &shared));
                }
            }
            RunOutcome::Interrupted if Instant::now() >= deadline => {
                return Err(exhausted(Budget::WallClock, &emu, &shared));
            }
            other => {
                let reason = match other {
                    RunOutcome::ProcessExited => match emu.exit_code {
                        Some(code) => format!("exited with code {code}"),
                        None => "exited".to_string(),
                    },
                    other => emu
                        .metrics
                        .exit_reason
                        .clone()
                        .unwrap_or_else(|| format!("{other:?}")),
                };
                return Err(EmulatedUnpackError::NoTransfer {
                    reason,
                    instructions: emu.inst_count,
                });
            }
        }
    };
    // The run is over; the gate has nothing more to decide.
    emu.exec_gate = None;

    let regions = dump_regions(&emu.state, &image_ranges);
    let dumped: u64 = regions.iter().map(|r| r.bytes.len() as u64).sum();
    if dumped > budget.max_dump_bytes {
        return Err(exhausted(Budget::DumpSize, &emu, &shared));
    }
    let (imports, unnamed_slots) = observed_imports(&emu, &regions, is_64bit);
    let gate_state = lock(&shared);
    let evidence = EmulationEvidence {
        oep: oep.0,
        instructions: emu.inst_count,
        layers: gate_state.layers,
        layer_entries: gate_state.layer_entries.clone(),
        oep_page: oep.1,
    };
    drop(gate_state);
    Ok(EmulatedUnpackResult {
        dump: ProcessDump {
            format,
            is_64bit,
            image_base: image_ranges[0].0,
            regions,
            imports,
            unnamed_slots,
            evidence,
        },
    })
}

fn lock(shared: &Mutex<GateState>) -> std::sync::MutexGuard<'_, GateState> {
    shared.lock().unwrap_or_else(|e| e.into_inner())
}

/// Load the image the way `sandbox` does, with no host input or output and
/// an empty environment.
fn build_emulator(binary: LoadedBinary, format: DumpFormat) -> anyhow::Result<Emulator> {
    use anyhow::Context;
    let mut state = MachineState::new();
    let mut linux_image = None;
    let mut pe_image = None;
    match format {
        DumpFormat::Pe => {
            pe_image = Some(crate::os::windows::loader::load_pe(&mut state, &binary)?);
        }
        DumpFormat::Elf => {
            let args = crate::os::linux::ProcessArgs {
                argv: vec!["packed".to_string()],
                envp: Vec::new(),
            };
            linux_image = Some(crate::os::linux::loader::load_elf_with_args(
                &mut state, &binary, &args,
            )?);
        }
    }
    let load_spec = binary.load_spec().context("binary has no load spec")?;
    let sleigh =
        fission_sleigh::runtime::RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(
            load_spec,
        )
        .context("no SLEIGH frontend for this binary")?
        .into_iter()
        .next()
        .context("no SLEIGH frontend for this binary")?;
    let lang_id = load_spec.pair.language_id.as_str().to_string();
    let arch = crate::ArchInfo::from_language_id(&lang_id, Some(&binary))
        .with_context(|| format!("unsupported architecture {lang_id}"))?;
    let os: Box<dyn crate::OsEnvironment> = match format {
        DumpFormat::Pe => Box::new(crate::WindowsEnv::new()),
        DumpFormat::Elf => Box::new(crate::LinuxEnv::new()),
    };
    let mut emu = Emulator::new(state, binary, sleigh, arch, os)?
        .with_host_stdin(false)
        .with_stdin_mock(None);
    emu.set_host_stdout_echo(false);
    if let Some(info) = linux_image {
        emu.apply_linux_image(info)?;
    }
    if let Some(info) = pe_image {
        emu.apply_windows_image(info)?;
    }
    Ok(emu)
}

fn ram_pages(state: &MachineState) -> Option<&im::HashMap<u64, MemoryPage>> {
    state.spaces.get(&state.ram_space()).map(|s| &s.pages)
}

fn resident_bytes(state: &MachineState) -> u64 {
    ram_pages(state).map_or(0, |p| p.len() as u64 * PAGE_SIZE)
}

/// Whether two versions of a page hold the same bytes. An absent page is a
/// page of zeros; a page whose bytes are an SMT array is never equal to
/// anything but itself.
fn same_content(a: Option<&MemoryPage>, b: Option<&MemoryPage>) -> bool {
    fn bytes(p: Option<&MemoryPage>) -> Option<Option<&Arc<Vec<u8>>>> {
        match p {
            None => Some(None),
            Some(MemoryPage::Concrete(d)) => Some(Some(d)),
            Some(MemoryPage::Symbolic { concrete, .. }) => Some(Some(concrete)),
            Some(MemoryPage::ArrayTheory { .. }) => None,
        }
    }
    match (bytes(a), bytes(b)) {
        (Some(Some(x)), Some(Some(y))) => Arc::ptr_eq(x, y) || x == y,
        (Some(None), Some(None)) => true,
        (Some(None), Some(Some(y))) | (Some(Some(y)), Some(None)) => y.iter().all(|&b| b == 0),
        _ => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GateStop {
    /// The first block of code written into the image.
    Oep {
        pc: u64,
        page: u64,
    },
    Layers,
    GuestMemory,
}

#[derive(Debug, Default)]
struct GateState {
    stop: Option<GateStop>,
    layers: u32,
    layer_entries: Vec<u64>,
}

/// A generated-code layer outside the image: the mapping it was entered in
/// and the pages as they were then.
struct Layer {
    start: u64,
    end: u64,
    pages: im::HashMap<u64, MemoryPage>,
}

struct WriteThenExecGate {
    /// RAM as the loader left it.
    initial: im::HashMap<u64, MemoryPage>,
    /// The loaded image: every mapping the loader made from the file, as
    /// opposed to the stack, heap and OS structures it maps anonymously.
    image: Vec<(u64, u64)>,
    /// Pages already allowed to run, as they were when allowed.
    approved: std::collections::HashMap<u64, Option<MemoryPage>>,
    layers: Vec<Layer>,
    max_layers: u32,
    max_guest_bytes: u64,
    shared: Arc<Mutex<GateState>>,
}

impl WriteThenExecGate {
    fn new(state: &MachineState, budget: &UnpackBudget, shared: Arc<Mutex<GateState>>) -> Self {
        let image = state
            .page_map
            .mappings()
            .iter()
            .filter(|m| !m.anon && m.prot & prot::ANON == 0)
            .map(|m| (m.start, m.end))
            .collect();
        Self {
            initial: ram_pages(state).cloned().unwrap_or_default(),
            image,
            approved: std::collections::HashMap::new(),
            layers: Vec::new(),
            max_layers: budget.max_layers,
            max_guest_bytes: budget.max_guest_bytes,
            shared,
        }
    }

    fn stop(&self, stop: GateStop) -> bool {
        lock(&self.shared).stop = Some(stop);
        true
    }
}

impl ExecGate for WriteThenExecGate {
    fn before_block(&mut self, state: &MachineState, pc: u64) -> bool {
        let Some(pages) = ram_pages(state) else {
            return false;
        };
        if pages.len() as u64 * PAGE_SIZE > self.max_guest_bytes {
            return self.stop(GateStop::GuestMemory);
        }
        let page = pc & PAGE_MASK;
        let current = pages.get(&page);
        if let Some(seen) = self.approved.get(&page) {
            if same_content(seen.as_ref(), current) {
                return false;
            }
        }
        if self.image.iter().any(|&(s, e)| page >= s && page < e) {
            if same_content(self.initial.get(&page), current) {
                // The stub's own code, as loaded.
                self.approved.insert(page, current.cloned());
                return false;
            }
            return self.stop(GateStop::Oep { pc, page });
        }
        // Outside the image: code the run generated. Re-entering a layer
        // whose page is unchanged since the layer began is the same layer.
        if self
            .layers
            .iter()
            .any(|l| page >= l.start && page < l.end && same_content(l.pages.get(&page), current))
        {
            self.approved.insert(page, current.cloned());
            return false;
        }
        let mut shared = lock(&self.shared);
        if shared.layers >= self.max_layers {
            shared.stop = Some(GateStop::Layers);
            return true;
        }
        shared.layers += 1;
        shared.layer_entries.push(pc);
        drop(shared);
        let (start, end) = state
            .page_map
            .mappings()
            .iter()
            .find(|m| m.contains(page))
            .map_or((page, page + PAGE_SIZE), |m| (m.start, m.end));
        self.layers.push(Layer {
            start,
            end,
            pages: pages.clone(),
        });
        self.approved.insert(page, current.cloned());
        false
    }
}

/// Every current mapping inside the loaded image's ranges, with its bytes.
fn dump_regions(state: &MachineState, image: &[(u64, u64)]) -> Vec<DumpRegion> {
    let ram = state.ram_space();
    let mut out = Vec::new();
    for m in state.page_map.mappings() {
        for &(s, e) in image {
            let start = m.start.max(s);
            let end = m.end.min(e);
            if start >= end {
                continue;
            }
            let bytes = state
                .read_space_readonly(ram, start, (end - start) as usize)
                .unwrap_or_else(|_| vec![0; (end - start) as usize]);
            out.push(DumpRegion {
                start,
                bytes,
                read: m.prot & prot::READ != 0,
                write: m.prot & (prot::WRITE | prot::WRITE_ORG) != 0,
                exec: m.prot & prot::EXEC != 0,
            });
        }
    }
    out.sort_by_key(|r| r.start);
    out
}

/// Pointer-sized slots of the dump that hold an address the OS layer handed
/// the guest for a resolved import.
fn observed_imports(
    emu: &Emulator,
    regions: &[DumpRegion],
    is_64bit: bool,
) -> (Vec<ObservedImport>, Vec<u64>) {
    let stubs: std::collections::HashMap<u64, crate::os::env::ResolvedStub> = emu
        .os
        .resolved_stubs()
        .into_iter()
        .map(|s| (s.stub, s))
        .collect();
    let (lo, hi) = emu.os.magic_range();
    // A bounded trampoline region can be scanned for addresses nothing
    // named; the open-ended default would match every `-1`.
    let bounded = hi.saturating_sub(lo) <= 1 << 24;
    let ptr = if is_64bit { 8usize } else { 4 };
    let mut imports = Vec::new();
    let mut unnamed = Vec::new();
    if stubs.is_empty() && !bounded {
        return (imports, unnamed);
    }
    for r in regions {
        let aligned = (r.start as usize).next_multiple_of(ptr) - r.start as usize;
        let mut at = aligned;
        while at + ptr <= r.bytes.len() {
            let v = if ptr == 8 {
                u64::from_le_bytes(r.bytes[at..at + 8].try_into().expect("8 bytes"))
            } else {
                u64::from(u32::from_le_bytes(
                    r.bytes[at..at + 4].try_into().expect("4 bytes"),
                ))
            };
            let slot = r.start + at as u64;
            if let Some(stub) = stubs.get(&v) {
                imports.push(ObservedImport {
                    slot,
                    module: stub.module.clone(),
                    symbol: import_symbol(&stub.symbol),
                });
            } else if bounded && v >= lo && v < hi {
                unnamed.push(slot);
            }
            at += ptr;
        }
    }
    (imports, unnamed)
}

fn import_symbol(name: &str) -> ImportSymbol {
    name.strip_prefix("Ordinal_")
        .and_then(|n| n.parse().ok())
        .map_or_else(
            || ImportSymbol::Name(name.to_string()),
            ImportSymbol::Ordinal,
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(fill: u8) -> MemoryPage {
        MemoryPage::Concrete(Arc::new(vec![fill; PAGE_SIZE as usize]))
    }

    #[test]
    fn absent_and_zero_pages_hold_the_same_bytes() {
        assert!(same_content(None, None));
        assert!(same_content(None, Some(&page(0))));
        assert!(!same_content(None, Some(&page(1))));
        let p = page(7);
        assert!(same_content(Some(&p), Some(&p.clone())));
        assert!(same_content(Some(&page(7)), Some(&page(7))));
        assert!(!same_content(
            Some(&MemoryPage::ArrayTheory { array_id: 1 }),
            None
        ));
    }

    #[test]
    fn ordinal_stub_names_become_ordinals() {
        assert_eq!(import_symbol("Ordinal_17"), ImportSymbol::Ordinal(17));
        assert_eq!(
            import_symbol("printf"),
            ImportSymbol::Name("printf".to_string())
        );
    }
}
