use super::Emulator;
#[cfg(doc)]
use super::types::RunOutcome;
use super::types::{
    DEFAULT_TTD_RUNTIME_BUDGET_BYTES, HOST_FILE_LOG_LIMIT, HOST_STDIN_LOG_LIMIT,
    SEEK_SETTLE_DISPATCH_LIMIT, SymbolicAddressPolicy, SymbolicStdin, UnansweredUserop,
    UnansweredUseropCause, UnansweredUseropPolicy,
};
use crate::arch::{ArchInfo, McuReset, ResetEntry};
use crate::os::env::OsEnvironment;
use crate::pcode::page_map::prot;
use crate::pcode::spaces::RegisterWindow;
use crate::pcode::state::MachineState;
use crate::trace::ExecutionTrace;
use anyhow::Result;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;
use fission_ttd::TTDRecorder;
use std::collections::BTreeMap;
use std::sync::Arc;

/// Ghidra x86 `define pcodeop` order (ia.sinc) — indices match CallOther const ids.
pub(super) const X86_FALLBACK_USEROPS: &[(u32, &str)] = &[
    (0, "segment"),
    (1, "in"),
    (2, "out"),
    (3, "sysenter"),
    (4, "sysexit"),
    (5, "syscall"),
    (6, "sysret"),
    (7, "swapgs"),
    (8, "invlpg"),
    (9, "invlpga"),
    (10, "invpcid"),
    (11, "rdtscp"),
    (12, "mwait"),
    (13, "mwaitx"),
    (14, "monitor"),
    (15, "monitorx"),
    (16, "swi"),
    (17, "LOCK"),
    (18, "UNLOCK"),
    (19, "XACQUIRE"),
    (20, "XRELEASE"),
];

fn merge_decode_context(
    base: Option<fission_sleigh::runtime::PackedContextOverride>,
    pending: Option<fission_sleigh::runtime::PackedContextOverride>,
) -> Option<fission_sleigh::runtime::PackedContextOverride> {
    match (base, pending) {
        (Some(base), Some(pending)) => Some(base.merge_override(pending)),
        (Some(base), None) => Some(base),
        (None, Some(pending)) => Some(pending),
        (None, None) => None,
    }
}

pub(super) fn effective_decode_context(
    base: Option<fission_sleigh::runtime::PackedContextOverride>,
    flowing: &mut Option<fission_sleigh::runtime::PackedContextOverride>,
    pending_at_current: Option<fission_sleigh::runtime::PackedContextOverride>,
    flow_masks: &[u32],
) -> Option<fission_sleigh::runtime::PackedContextOverride> {
    if let Some(pending_flow) = pending_at_current.and_then(|p| p.retain_flow_mask(flow_masks)) {
        *flowing = merge_decode_context(*flowing, Some(pending_flow));
    }
    merge_decode_context(merge_decode_context(base, *flowing), pending_at_current)
}

impl Emulator {
    /// The effective decode context at `address` under the current runtime
    /// state: the image/ISA base override, the flowing context from the
    /// previous executed instruction, and any address-targeted globalset.
    pub(super) fn decode_context_at(
        &self,
        address: u64,
    ) -> Option<fission_sleigh::runtime::PackedContextOverride> {
        let pending = self.context_commit_overrides.get(&address).copied();
        merge_decode_context(
            merge_decode_context(self.decode_context, self.flowing_context),
            pending,
        )
    }
    /// Construct an emulator for the given binary.
    ///
    /// `arch` and `os` are chosen by the caller (typically the CLI / sandbox
    /// entry point) based on the binary's target platform.
    pub fn new(
        mut state: MachineState,
        binary: LoadedBinary,
        sleigh: RuntimeSleighFrontend,
        arch: ArchInfo,
        os: Box<dyn OsEnvironment>,
    ) -> Result<Self> {
        let pc = binary.inner().entry_point;
        state.page_map.set_64bit(binary.inner().is_64bit);

        // The guest's byte order is its language's (the manifest entry the
        // frontend was built from): the lifted p-code assumes it. `arch`
        // stands in only for a language that records none. A caller may pair
        // a language with another variant's `ArchInfo` (an LE PowerPC
        // language with `ArchInfo::ppc32()`); the lift still decides.
        let big_endian =
            match fission_sleigh::runtime::ProcessorRuntimeProfile::from_entry(sleigh.entry())
                .map(|profile| profile.endian)
            {
                Ok(fission_sleigh::runtime::RuntimeEndian::Big) => true,
                Ok(fission_sleigh::runtime::RuntimeEndian::Little) => false,
                _ => arch.endian == crate::arch::Endianness::Big,
            };

        // Patch imports (IAT/PLT/MMIO) before execution starts. Only after
        // that does the environment know how wide this process is, and so
        // where it put the trampolines. The slots it writes are guest words,
        // so the guest's byte order is known first (the rest of the space
        // layout comes from the frontend below).
        state.spaces_layout.big_endian = big_endian;
        os.patch_imports(&mut state, &binary)?;
        let magic_range = os.magic_range();

        // One lookup for both register and userop tables (avoids cloning twice
        // and scanning the entry catalog twice per `Emulator::new`).
        let sla_maps = if let Some(spec) = binary.load_spec() {
            // A language with no compiled form has no table; a `.sla` that
            // should exist but failed is an error, not an empty map that would
            // leave every register unnamed.
            fission_sleigh::runtime::try_sla_runtime_maps_for_load_spec(spec)?
        } else {
            None
        };
        let register_map = sla_maps
            .as_ref()
            .map(|maps| maps.registers().clone())
            .unwrap_or_default();

        // Before the frontend is shared: the mode is a fact about this image
        // and this language, and it does not change during a run.
        // The loader's rule, as static analysis applies it
        // (`decode_context_for_address`): a stripped Cortex-M image is all
        // Thumb and all even-addressed.
        let decode_context = if binary.decodes_in_low_bit_mode(binary.entry_point) {
            sleigh.low_bit_code_mode_override()
        } else {
            None
        };

        let sleigh_arc = Arc::new(sleigh);

        // Resolve SLA-native space indices. Guest image may already have been
        // loaded under the fallback ram id (3); migrate pages if SLA differs.
        let mut layout = sleigh_arc
            .compiled_frontend()
            .map(crate::pcode::spaces::SpaceLayout::from_compiled)
            .unwrap_or_default();
        layout.big_endian = big_endian;
        let old_ram = state.spaces_layout.ram;
        let old_reg = state.spaces_layout.register;
        let old_unique = state.spaces_layout.unique;
        if old_ram != layout.ram {
            if let Some(space) = state.spaces.remove(&old_ram) {
                state.spaces.insert(layout.ram, space);
            }
        }
        if old_reg != layout.register {
            if let Some(space) = state.spaces.remove(&old_reg) {
                state.spaces.insert(layout.register, space);
            }
        }
        if old_unique != layout.unique {
            if let Some(space) = state.spaces.remove(&old_unique) {
                state.spaces.insert(layout.unique, space);
            }
        }
        state.spaces_layout = layout.clone();
        for (name, &idx) in &layout.by_name {
            if !state.spaces.contains_key(&idx) {
                state
                    .spaces
                    .insert(idx, crate::pcode::state::AddressSpace::new(name.clone()));
            }
        }
        tracing::info!(
            "SpaceLayout: ram={}, register={}, unique={} (from SLA)",
            layout.ram,
            layout.register,
            layout.unique
        );

        // Prefer SLA `<userop_head>` (via packaged .sla) so CallOther names resolve
        // ("syscall", "cpuid", …). CompiledFrontend may ship without the table.
        let mut userop_map = sla_maps
            .as_ref()
            .map(|maps| maps.userops().clone())
            .unwrap_or_default();
        if let Some(cf) = sleigh_arc.compiled_frontend() {
            for (id, name) in cf.userops.iter() {
                userop_map.entry(*id).or_insert_with(|| name.clone());
            }
        }
        // Only run the zero-byte probe when neither `.sla` nor compiled frontend
        // supplied userops; normal decoding also merges `details.userops` lazily.
        if userop_map.is_empty() {
            let probe_bytes = [0u8; 16];
            if let Ok((_, _, details)) = sleigh_arc.decode_and_lift_with_details(&probe_bytes, pc) {
                for (id, name) in details.userops.iter() {
                    userop_map.entry(*id).or_insert_with(|| name.clone());
                }
            }
        }
        if userop_map.is_empty() {
            // Last-resort x86 ia.sinc order if SLA USEROP_HEAD still missing.
            let lang = binary
                .load_spec()
                .map(|s| s.pair.language_id.as_str())
                .unwrap_or("");
            if lang.starts_with("x86:") {
                for (id, name) in X86_FALLBACK_USEROPS {
                    userop_map.insert(*id, (*name).to_string());
                }
                tracing::warn!(
                    "SLA userops empty; using x86 fallback table ({} entries)",
                    userop_map.len()
                );
            } else {
                tracing::warn!("No Sleigh userop table loaded; CallOther names may be userop_N");
            }
        } else {
            tracing::info!(
                "Loaded {} Sleigh userops (sample: {:?})",
                userop_map.len(),
                userop_map.iter().take(8).collect::<Vec<_>>()
            );
        }

        // Computed lazily on first `register_state()` call so non-TTD
        // emulators skip the quadratic register containment filter.
        let snapshot_registers = None;

        let mut emu = Self {
            state,
            binary,
            sleigh: sleigh_arc,
            pc,
            register_map,
            snapshot_registers,
            arch,
            os: Arc::from(os),
            snapshots: Vec::new(),
            snapshot_triggers: Vec::new(),
            trace: ExecutionTrace::disabled(),
            userop_map,
            registered_userops: 0,
            inst_count: 0,
            max_inst: None,
            pcode_ops: 0,
            shadow_mode: crate::observe::ShadowMode::Off,
            taint: crate::taint::TaintState::new(),
            symbolic_stdin_bytes: 0,
            taint_marked_bytes: 0,
            observers: Vec::new(),
            observe: crate::observe::ObserveMask::NONE,
            pcode_budget_pc: None,
            stdin_buffer: None,
            host_stdin: false,
            host_stdin_reader: None,
            host_stdin_consumed: 0,
            host_files_lost_from: None,
            host_stdin_outcomes: 0,
            host_stdin_log: fission_ttd::trace::StdinLog::new(HOST_STDIN_LOG_LIMIT),
            host_stdin_log_enabled: false,
            host_stdout: true,
            replay_quiet: false,
            ttd: TTDRecorder::new(),
            ttd_runtime_snapshots: BTreeMap::new(),
            ttd_runtime_buffers: std::collections::HashMap::new(),
            ttd_runtime_bytes: 0,
            ttd_runtime_budget: DEFAULT_TTD_RUNTIME_BUDGET_BYTES,
            ttd_snapshot_interval: 0,
            ttd_last_snapshot_inst: 0,
            ttd_seek_run: false,
            ttd_replaying: false,
            ttd_furthest_step: 0,
            seek_settle_dispatch_limit: SEEK_SETTLE_DISPATCH_LIMIT,
            tick_count: 0,
            tsc_reads: 0,
            sym_events: Vec::new(),
            sym_stop_requested: false,
            concolic_stop_on_branch: false,
            vfs: crate::os::vfs::SimVFS::new(),
            solver: fission_solver::Solver::new(),
            symbolic_address_policy: SymbolicAddressPolicy::default(),
            unanswered_userop_policy: UnansweredUseropPolicy::default(),
            pending_unanswered_userop: None,
            made_up: Default::default(),
            symbolic_stdin: SymbolicStdin::default(),
            block_cache: crate::block_cache::BlockCache::new(),
            single_step: false,
            thread_blocks: true,
            exit_code: None,
            scratch: None,
            errno_cell: None,
            stdio_block: None,
            call_stack: crate::call_stack::CallStack::default(),
            watchpoints: Vec::new(),
            watch_hit: None,
            hle_call_frame: None,
            current_insn_pc: 0,
            current_insn_len: 0,
            breakpoints: std::collections::BTreeSet::new(),
            prefix_call_sites: std::collections::BTreeSet::new(),
            pending_prefix_call_stop: None,
            control_reconvergence_cache: std::collections::HashMap::new(),
            halt_requested: false,
            strict_hle: false,
            allowed_code_pcs: None,
            task_switch_requested: false,
            magic_range,
            decode_context,
            context_commit_overrides: std::collections::BTreeMap::new(),
            flowing_context: None,
            isa_mode_committed: false,
            cortex_m: crate::arch::cortex_m::CortexMState::at_reset(),
            image_info: None,
            pe_image_info: None,
            signals: crate::os::linux::signal::SignalState::default(),
            win_last_error: 0,
            pc_override: None,
            metrics: crate::metrics::EmulatorMetrics::default(),
            heap_cursor: 0,
            fs_base: 0,
            gs_base: 0,
            clear_child_tid: 0,
            slept_ns: 0,
            current_tid: 1000,
            callother_result: 0,
            memory_fault: None,
            memory_fault_guest: None,
            last_fault: None,
            exit_signal: None,
            insn_checkpoint: Vec::new(),
            next_translation_revision: 1,
            known_code_revisions: std::collections::HashMap::new(),
            latest_block_revisions: Default::default(),
            active_block_revision: None,
            pending_attempted_insn: None,
            deadline: None,
            next_behavior_event_id: 1,
            blocked_syscall_events: BTreeMap::new(),
            unpack_tracker: None,
            last_branch_was_call: false,
        };

        // Default SP if no OS image applies one (bare metal): the top of the
        // stack `loader::map_binary_to_state` maps, which is also where the OS
        // images put theirs.
        let sp_base = crate::loader::default_stack_top(emu.arch.pointer_size == 8);
        let narrow = emu
            .register_location(emu.arch.sp_reg)
            .ok()
            .and_then(|(_, _, size)| crate::loader::narrow_stack(size, &emu.binary));
        let reset = emu.arch.mcu_reset();
        let sp_init = if let Some(sp) = emu.arch.fixed_stack_reset() {
            sp
        } else if let (Some((base, sp)), None) = (narrow, &reset) {
            emu.state
                .page_map
                .map_region(base, 0x1000, crate::pcode::page_map::prot::RW, true);
            sp
        } else if emu.arch.cc.stack_grows_up() {
            // The bottom, with a page for the caller's frame below it.
            sp_base - crate::loader::DEFAULT_STACK_SIZE + 0x1000
        } else {
            // A biased ABI (SPARC V9) keeps its frame at `sp + bias`; leave the
            // register-window save area there below the top of the stack.
            sp_base
                .saturating_sub(emu.arch.cc.register_window_save_bytes())
                .saturating_sub(emu.arch.cc.stack_bias())
        };
        let _ = emu.write_register_u64(emu.arch.sp_reg, sp_init);
        if let Some(reset) = &reset {
            emu.apply_mcu_reset(reset)?;
        }

        // A flat image (raw, Intel HEX, S-record, UF2) on a 16-bit address
        // space carries only its own bytes, so a part's RAM would be missing
        // and the first stack push would fault. Without a memory map, the
        // whole 64 KiB around the image is RAM. The Z380 has 32-bit registers
        // but resets into Native mode, with that same 64 KiB space. A part with
        // a reset record has said which memory it has.
        if reset.is_none()
            && (emu.arch.pointer_size == 2 || emu.arch.name.starts_with("Z380:"))
            && crate::os::is_flat_image_format(&emu.binary.inner().format)
        {
            emu.state
                .page_map
                .map_region(0, 0x1_0000, crate::pcode::page_map::prot::RWX, true);
        }

        // Architectural reset values for ordinary x86 floating-point state.
        // Some minimal language variants do not expose these registers.
        if emu.arch.name.starts_with("x86:") {
            if emu.register_location("MXCSR").is_ok() {
                emu.write_register_u64("MXCSR", 0x1f80)?;
            }
            if emu.register_location("FPUControlWord").is_ok() {
                emu.write_register_u64("FPUControlWord", 0x037f)?;
            }
            if emu.register_location("FPUTagWord").is_ok() {
                // x87 reset state: all eight physical registers are empty.
                emu.write_register_u64("FPUTagWord", 0xffff)?;
            }
        }
        if emu.arch.name.starts_with("AARCH64") {
            crate::arch::aarch64::initialize_cpu_state(&mut emu)?;
        }
        if emu.arch.name.starts_with("SuperH4:") {
            // Linux starts SH-4 user code with FPSCR = 0x00080000: PR=1, double
            // precision (`FPSCR_INIT`). The spec's FP constructors test the
            // unpacked bytes, not FPSCR. A bare-metal image that starts from
            // reset writes FPSCR itself.
            emu.write_register_u64("FPSCR", 0x0008_0000)?;
            emu.write_register_u64("FPSCR_PR", 1)?;
        }

        // Enable PageFault checks for user-mode RAM after layout is ready.
        emu.state.enforce_page_faults = true;

        Ok(emu)
    }

    /// Put a microcontroller in its reset state. An OS image applied later
    /// replaces the stack pointer. A flat image (raw, Intel HEX, S-record)
    /// also gets the memory it does not carry, and the reset entry when
    /// its own entry names no byte of the image.
    fn apply_mcu_reset(&mut self, reset: &McuReset) -> Result<()> {
        self.write_register_u64(self.arch.sp_reg, reset.stack_pointer)?;
        let space = |name: &str| {
            let by_name = &self.state.spaces_layout.by_name;
            by_name
                .get(name)
                .copied()
                .ok_or_else(|| anyhow::anyhow!("{} has no {name} space", self.arch.name))
        };
        if reset.register_window > 0 {
            let window = RegisterWindow {
                space: space("INTMEM")?,
                len: reset.register_window,
            };
            self.state.spaces_layout.register_window = Some(window);
        }
        if !reset.sfr.is_empty() {
            let sfr = space("SFR")?;
            for &(address, value) in reset.sfr {
                self.state.write_space(sfr, address, &[value])?;
            }
        }
        if !crate::os::is_flat_image_format(&self.binary.inner().format) {
            return Ok(());
        }
        let in_image = |address: u64| {
            self.binary.sections.iter().any(|s| {
                address >= s.virtual_address && address - s.virtual_address < s.virtual_size
            })
        };
        let entry = if in_image(self.pc) {
            None
        } else {
            match reset.entry {
                ResetEntry::At(address) => in_image(address).then_some(address),
                ResetEntry::Vector16(vector) => self
                    .binary
                    .view_bytes_exact(vector, 2)
                    .map(|b| u64::from(u16::from_be_bytes([b[0], b[1]]))),
            }
        };
        let page = crate::pcode::page_map::PAGE_SIZE;
        for address in reset.memory.clone().step_by(page as usize) {
            if !self.state.page_map.is_mapped(address) {
                self.state.page_map.map_region(
                    address,
                    page,
                    prot::VALID | prot::READ | prot::WRITE,
                    false,
                );
            }
        }
        if let Some(entry) = entry {
            self.pc = entry;
        }
        Ok(())
    }

    /// Construct an emulator over a memory image that has no file behind it:
    /// a process snapshot, a memory dump, a region a debugger read.
    ///
    /// `state` already holds the image. `language_id` is the Sleigh language
    /// (`"x86:LE:32:default"`) and `format` the container the process came
    /// from (`"PE"`, `"ELF"`), which is what picks the calling convention and
    /// the OS model's width. Nothing else about a binary is needed, and
    /// nothing in `state` is written: [`Self::new`] patches the import table
    /// of the binary it is given, which for a snapshot would overwrite slots
    /// the captured process had already resolved. The OS environment still
    /// gets its `patch_imports` call (that is where it learns the process's
    /// width), with a binary that imports nothing.
    ///
    /// The program counter is left at 0; the caller sets it.
    pub fn from_image(
        state: MachineState,
        language_id: &str,
        format: &str,
        os: Box<dyn OsEnvironment>,
    ) -> Result<Self> {
        let bitness: u8 = language_id
            .split(':')
            .nth(2)
            .and_then(|size| size.parse().ok())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "`{language_id}` is not a Sleigh language id (processor:endian:size:variant)"
                )
            })?;
        let binary = fission_loader::loader::LoadedBinaryBuilder::new(
            "<memory image>".to_string(),
            fission_loader::loader::DataBuffer::Heap(Vec::new()),
        )
        .format(format)
        .arch_spec(language_id)
        .is_64bit(bitness == 64)
        .build()?;
        let load_spec = binary
            .load_spec()
            .ok_or_else(|| anyhow::anyhow!("no load spec for `{language_id}`"))?;
        let sleigh = RuntimeSleighFrontend::new_for_load_spec(load_spec)
            .map_err(|e| anyhow::anyhow!("no Sleigh frontend for `{language_id}`: {e}"))?;
        let arch = ArchInfo::from_language_id(language_id, Some(&binary))?;
        Self::new(state, binary, sleigh, arch, os)
    }

    /// Bump-allocate `size` bytes from the guest heap (extends `brk` as needed).
    ///
    /// Aligns to 16 bytes. `free` is a no-op for this allocator (no reuse).
    ///
    /// Fails -- for the guest's `malloc`, with `NULL` -- when the break cannot
    /// move that far: the size is the guest's, and `malloc((size_t)-1)` used
    /// to saturate to the top of the address space and ask for all of it.
    pub fn heap_alloc(&mut self, size: u64) -> Result<u64> {
        let size = size
            .max(1)
            .checked_add(15)
            .map(|n| n & !15u64)
            .ok_or_else(|| anyhow::anyhow!("heap_alloc of 0x{size:X} bytes overflows"))?;
        if self.heap_cursor == 0 {
            let base = self.state.page_map.brk.max(self.state.page_map.brk_base);
            if base == 0 {
                self.state.page_map.set_brk_base(0x0000_0000_5000_0000);
            }
            self.heap_cursor = self.state.page_map.brk.max(self.state.page_map.brk_base);
        }
        let ptr = self.heap_cursor;
        let end = ptr
            .checked_add(size)
            .ok_or_else(|| anyhow::anyhow!("heap_alloc of 0x{size:X} bytes overflows"))?;
        if end > self.state.page_map.brk && self.state.page_map.set_brk(end) != end {
            anyhow::bail!("heap_alloc of 0x{size:X} bytes: the break cannot reach 0x{end:X}");
        }
        // Fresh from the allocator's point of view, so zero -- without
        // building a host buffer the size of the request.
        self.state.zero_range(ptr, size);
        self.heap_cursor = end;
        Ok(ptr)
    }

    /// Attach ELF image metadata and apply stack pointer / PC / brk from it.
    pub fn apply_linux_image(
        &mut self,
        info: crate::os::linux::image_info::ImageInfo,
    ) -> Result<()> {
        // An ARM ELF marks a Thumb entry point with the address's low bit.
        self.pc = self.normalize_low_bit_code_entry(info.entry);
        if self.arch.fixed_stack_reset().is_none() {
            crate::os::linux::image_info::apply_stack_pointer(self, &info)?;
        }
        if let Some(toc) = info.entry_toc {
            self.write_register_u64("r2", toc)?;
        }
        // Linux starts an Alpha process with the FPCR dynamic rounding mode
        // (bits 59:58) set to round-to-nearest; `/D` instructions read it.
        if self.arch.name.starts_with("21264:") {
            self.write_register_u64("FPCR", 2 << 58)?;
        }
        self.state.page_map.brk = info.brk;
        self.state.page_map.brk_base = info.brk;
        // Heap bump starts at program break.
        self.heap_cursor = info.brk;

        // Seed VFS so openat/read/mmap (ld.so path) can see the main binary.
        // Share one backing `Arc<Vec<u8>>` across all aliases instead of copying four times.
        let guest_name = info.execfn.clone();
        let host_path = self.binary.inner().path.clone();
        let bytes = Arc::new(self.binary.inner().data.as_slice().to_vec());
        self.vfs.seed_path_shared(&guest_name, Arc::clone(&bytes));
        self.vfs.seed_path_shared(&host_path, Arc::clone(&bytes));
        let execfn_path = std::path::Path::new(&info.execfn);
        let is_host_binary_path = execfn_path == std::path::Path::new(&host_path);
        let exe_link_target = if execfn_path.is_absolute() && !is_host_binary_path {
            info.execfn.clone()
        } else {
            let basename = execfn_path
                .file_name()
                .and_then(|name| name.to_str())
                .filter(|name| !name.is_empty())
                .unwrap_or("guest");
            format!("/fission-guest/{basename}")
        };
        self.vfs
            .seed_path_shared(&exe_link_target, Arc::clone(&bytes));
        self.vfs.seed_symlink("/proc/self/exe", exe_link_target);
        if !host_path.is_empty() {
            self.vfs
                .alias_host(&guest_name, std::path::PathBuf::from(&host_path));
            self.vfs
                .alias_host(&host_path, std::path::PathBuf::from(&host_path));
        }
        // Also seed argv[0]-style basenames.
        if let Some(base) = std::path::Path::new(&guest_name)
            .file_name()
            .and_then(|s| s.to_str())
        {
            self.vfs.seed_path_shared(base, bytes);
        }

        self.image_info = Some(info);
        crate::os::linux::LinuxStdio::bind_data_imports(self)?;
        Ok(())
    }

    /// Attach PE image metadata and apply stack pointer / PC from it.
    /// The active stack pointer, whatever this architecture calls it.
    pub fn read_stack_pointer(&mut self) -> u64 {
        let sp = self.arch.sp_reg;
        self.read_register_u64(sp).unwrap_or(0)
    }

    /// Write the active stack pointer.
    pub fn write_stack_pointer(&mut self, value: u64) -> Result<()> {
        let sp = self.arch.sp_reg;
        self.write_register_u64(sp, value)
    }

    /// Commit `ISAModeSwitch` to the decode context: ARM's `setISAMode`.
    ///
    /// SLEIGH models interworking in two halves. `SetISAModeSwitch(value)`
    /// writes the `ISAModeSwitch` register, and `setISAMode()` -- a userop --
    /// copies it into the `TMode` *context*, which is what the decoder reads.
    /// Only the first half is p-code; without the second the decode context
    /// never moves, so a `bx` into the other instruction set kept decoding in
    /// the mode the image started in.
    ///
    /// A mode change invalidates every cached block, because the same
    /// address decodes to different instructions in the two modes and the
    /// translation cache is keyed on the address alone. That is why the flush
    /// is conditional: `bx lr` is how every Thumb function returns, and it
    /// commits Thumb again each time. Flushing on those would be flushing
    /// on every return.
    pub fn commit_isa_mode(&mut self) {
        // Not `unwrap_or(0)`. A failed read would read as "ARM", and switching
        // a Thumb-only image into ARM mode makes every instruction after it
        // nonsense -- ARM has an encoding for nearly every word, so it would
        // not even fail. Leaving the mode alone when the answer is unknown is
        // the only safe direction.
        // The runtime `.sla` register map names the byte `TB`; the cspec
        // exposes it to loaders/ABI code as `ISAModeSwitch`. Accept either
        // name so an architecture that lacks the register stays inert.
        let Ok(raw) = self
            .read_register_u64("ISAModeSwitch")
            .or_else(|_| self.read_register_u64("TB"))
        else {
            return;
        };
        let Some(wanted) = self.sleigh.isa_mode_override(raw != 0) else {
            return;
        };
        // The committed mode supersedes whatever an earlier `globalset` left
        // flowing (a static `blx` into the other instruction set), even when
        // `decode_context` already holds the wanted value.
        self.drop_flowing_isa_mode();
        self.isa_mode_committed = true;
        if self.decode_context == Some(wanted) {
            return;
        }
        tracing::debug!(
            "ISA mode -> {} at 0x{:X}",
            if raw != 0 { "Thumb" } else { "ARM" },
            self.pc
        );
        self.decode_context = Some(wanted);
        self.block_cache.flush_all();
    }

    /// Remove the ISA-mode bits from the flowing decode context.
    pub(super) fn drop_flowing_isa_mode(&mut self) {
        if let Some(fields) = self.sleigh.isa_mode_override(true) {
            self.flowing_context = self
                .flowing_context
                .and_then(|flowing| flowing.without_fields(fields));
        }
    }

    pub fn apply_windows_image(
        &mut self,
        info: crate::os::windows::image_info::PeImageInfo,
    ) -> Result<()> {
        crate::os::windows::image_info::apply_stack_and_entry(self, &info)?;
        self.pe_image_info = Some(info);
        Ok(())
    }

    /// Set how symbolic LOAD/STORE addresses are handled. See
    /// [`SymbolicAddressPolicy`].
    pub fn set_symbolic_address_policy(&mut self, policy: SymbolicAddressPolicy) {
        self.symbolic_address_policy = policy;
    }

    pub fn symbolic_address_policy(&self) -> SymbolicAddressPolicy {
        self.symbolic_address_policy
    }

    /// Set what happens when a userop is reached that no environment
    /// answers. See [`UnansweredUseropPolicy`].
    pub fn set_unanswered_userop_policy(&mut self, policy: UnansweredUseropPolicy) {
        self.unanswered_userop_policy = policy;
    }

    pub fn unanswered_userop_policy(&self) -> UnansweredUseropPolicy {
        self.unanswered_userop_policy
    }

    /// Record that `name` has no answer. Every site that used to count a
    /// userop in `metrics.unhandled_userops` goes through here, so the metric
    /// and the policy decision cannot drift apart.
    pub fn note_unanswered_userop(&mut self, name: &str) {
        self.note_unanswered_userop_cause(name, UnansweredUseropCause::NoHandler);
    }

    pub(crate) fn note_unanswered_userop_cause(
        &mut self,
        name: &str,
        cause: UnansweredUseropCause,
    ) {
        let counted = match &cause {
            UnansweredUseropCause::NoHandler => name.to_string(),
            UnansweredUseropCause::HandlerFailed(_) => format!("{name} (dispatch error)"),
        };
        self.metrics.note_unhandled_userop(&counted);
        self.pending_unanswered_userop = Some((name.to_string(), cause));
    }

    /// Consume the pending unanswered userop. Under
    /// [`UnansweredUseropPolicy::Fail`] it is an error, raised before the
    /// caller writes any output; otherwise it only clears the flag.
    pub(crate) fn settle_unanswered_userop(&mut self) -> anyhow::Result<()> {
        let Some((name, cause)) = self.pending_unanswered_userop.take() else {
            return Ok(());
        };
        if self.unanswered_userop_policy == UnansweredUseropPolicy::Fail {
            return Err(UnansweredUserop {
                pc: self.current_instruction_pc(),
                name,
                cause,
            }
            .into());
        }
        Ok(())
    }

    pub(crate) fn symbolic_address_limit(&self) -> Option<usize> {
        match self.symbolic_address_policy {
            SymbolicAddressPolicy::ConcreteFallback => None,
            SymbolicAddressPolicy::Concretize { max_targets } if max_targets > 0 => {
                Some(max_targets)
            }
            SymbolicAddressPolicy::Concretize { .. } => None,
        }
    }

    /// Give the guest these values for its standard input during a concolic
    /// replay, by position in the stream ([`Self::symbolic_stdin_position`]).
    pub fn set_symbolic_stdin_overrides(&mut self, overrides: BTreeMap<usize, u8>) {
        self.symbolic_stdin.overrides = overrides;
    }

    pub fn clear_symbolic_stdin_overrides(&mut self) {
        self.symbolic_stdin.overrides.clear();
    }

    /// The position in the standard input of the byte `variable` stands for,
    /// or `None` when it is not one.
    pub fn symbolic_stdin_position(
        &self,
        variable: fission_solver::ast::SymNodeId,
    ) -> Option<usize> {
        self.symbolic_stdin.positions.get(&variable).copied()
    }

    /// Put a replay's values into the standard-input bytes `chunk`, which the
    /// current read is about to deliver after the `delivered` before them.
    pub(crate) fn override_symbolic_stdin(&self, delivered: usize, chunk: &mut [u8]) {
        if self.symbolic_stdin.overrides.is_empty() {
            return;
        }
        let first = self.symbolic_stdin_bytes.saturating_add(delivered);
        for (position, byte) in (first..).zip(chunk) {
            if let Some(&value) = self.symbolic_stdin.overrides.get(&position) {
                *byte = value;
            }
        }
    }

    /// Restore a machine-state checkpoint that carries no full guest-runtime
    /// snapshot (a manually built simulation state, not a
    /// [`crate::concolic::ConcolicPathState`]).
    ///
    /// Validates the active OS environment's concolic snapshot capability,
    /// preserves host hooks, flushes stale cached blocks, clears transient
    /// fault/termination metadata, and leaves global telemetry/budgets alone.
    pub fn restore_machine_checkpoint(
        &mut self,
        machine_state: &MachineState,
        pc: u64,
        step_index: u64,
        vfs: Option<&crate::os::vfs::SimVFS>,
        stdin_buffer: Option<&[u8]>,
    ) -> Result<()> {
        let _ = self.os.capture_concolic_state()?;
        let hooks = std::mem::take(&mut self.state.hooks);
        self.state = machine_state.clone();
        self.state.hooks = hooks;
        self.state.normalize_host_reg_file();
        self.block_cache.flush_all();

        self.pc = pc;
        self.inst_count = step_index;
        if let Some(vfs) = vfs {
            self.vfs = vfs.clone();
        }
        self.stdin_buffer = stdin_buffer.map(<[u8]>::to_vec);
        self.pc_override = None;
        self.exit_code = None;
        self.exit_signal = None;
        self.last_fault = None;
        self.memory_fault = None;
        self.memory_fault_guest = None;
        self.halt_requested = false;
        self.task_switch_requested = false;
        self.pcode_budget_pc = None;
        self.insn_checkpoint.clear();
        self.blocked_syscall_events.clear();
        Ok(())
    }

    /// Align an entry address carrying a language's low-bit code-mode marker
    /// (ARM/Thumb's bit 0) and select that decode mode.
    ///
    /// `call --addr 0x2061d` on a Thumb function passes the ABI's odd address
    /// the way `bx`/`blx` would; decoding from the odd address itself reads
    /// the wrong bytes. A language without a low-bit mode returns the address
    /// unchanged.
    pub fn normalize_low_bit_code_entry(&mut self, address: u64) -> u64 {
        let low_bit = address & 1 == 1;
        let load_bias = self.image_info.as_ref().map_or(0, |info| {
            info.load_addr.wrapping_sub(self.binary.inner().image_base)
        });
        let lookup_addr = if load_bias != 0 && address >= load_bias {
            address - load_bias
        } else {
            address
        };
        let wants_low = low_bit || self.binary.decodes_in_low_bit_mode(lookup_addr);
        let Some(low_mode) = self.sleigh.low_bit_code_mode_override() else {
            return if low_bit { address } else { address };
        };
        let mode = if wants_low {
            low_mode
        } else {
            let Some(arm_mode) = self.sleigh.isa_mode_override(false) else {
                return if low_bit { address & !1 } else { address };
            };
            arm_mode
        };
        let merged = match self.decode_context {
            Some(base) => base.merge_override(mode),
            None => mode,
        };
        if self.decode_context != Some(merged) {
            self.decode_context = Some(merged);
            self.block_cache.flush_all();
        }
        if low_bit { address & !1 } else { address }
    }

    /// Override the SLEIGH decode context used for subsequent instructions.
    ///
    /// Most targets never need this: the loader derives the context from the
    /// image (for example a stripped Cortex-M image decodes as Thumb). A raw
    /// image whose language keeps all instruction selection in context bits
    /// (CIL's loader-painted `ok`/`sd` fields) has no container fact to derive
    /// them from, so a caller can supply the override explicitly.
    pub fn set_decode_context(
        &mut self,
        context: Option<fission_sleigh::runtime::PackedContextOverride>,
    ) {
        self.decode_context = context;
    }

    pub fn with_max_inst(mut self, max: Option<u64>) -> Self {
        self.max_inst = max;
        self
    }

    pub fn set_deadline(&mut self, deadline: Option<std::time::Instant>) {
        self.deadline = deadline;
    }

    pub fn with_deadline(mut self, deadline: Option<std::time::Instant>) -> Self {
        self.deadline = deadline;
        self
    }

    /// Let console reads with no mock reach the host's standard input.
    pub fn with_host_stdin(mut self, enabled: bool) -> Self {
        self.host_stdin = enabled;
        self
    }

    pub fn with_stdin_mock(mut self, mock: Option<String>) -> Self {
        self.stdin_buffer = mock.map(|s| s.into_bytes());
        // Keep VFS fd 0 in sync so `sys_read` (not only libc read) sees the mock.
        if let Some(ref bytes) = self.stdin_buffer {
            if let Some(f) = self.vfs.files.get_mut(&0) {
                f.content = std::sync::Arc::new(bytes.clone());
                f.cursor = 0;
            }
        }
        self
    }

    /// Seed guest stdin (fd 0) with concrete bytes and optional taint sources.
    ///
    /// When `taint` is true, each byte is registered as a solver var and tagged
    /// in shadow memory only after a later read fills guest RAM — the read HLE
    /// path already taints the destination buffer. This helper mainly seeds VFS.
    pub fn seed_stdin(&mut self, data: &[u8]) {
        self.stdin_buffer = Some(data.to_vec());
        if let Some(f) = self.vfs.files.get_mut(&0) {
            f.content = std::sync::Arc::new(data.to_vec());
            f.cursor = 0;
        }
    }

    /// Enable run-loop stops on tainted CBranch (for `SimulationManager` / explore).
    /// Stop the run at the first tainted `CBRANCH`.
    ///
    /// Turns the shadow layer on, because there is no such thing as a tainted
    /// branch without it. Shadow is off by default now -- asking for a
    /// behaviour that depends on it is what asks for it.
    pub fn with_concolic_stop(mut self, enabled: bool) -> Self {
        self.concolic_stop_on_branch = enabled;
        if enabled {
            // Builder, so nothing is compiled yet and the cache flush that
            // `set_shadow_mode` exists for has nothing to flush.
            self.shadow_mode = crate::observe::ShadowMode::Symbolic;
        }
        self
    }

    /// Enable TTD recording with a given snapshot interval (N instructions per snapshot).
    ///
    /// Enables memory/shadow delta tracing while recording; snapshots land at
    /// block boundaries.
    pub fn with_ttd(mut self, interval: u64) -> Self {
        self.ttd_snapshot_interval = interval;
        if interval > 0 {
            self.ttd.start_recording();
            self.state.tracing_memory = true;
            self.vfs.record_host_files(HOST_FILE_LOG_LIMIT);
            self.host_stdin_log_enabled = true;
        }
        self
    }

    /// The registers a TTD snapshot should record, from the language's own
    /// register map rather than a per-architecture table.
    ///
    /// One filter: **maximal only**. `EAX`, `AX`, `AL` and `AH` are views of
    /// `RAX`'s storage, so recording them all would store the same bytes five
    /// times and -- worse -- restoring them in map order would write `AL` over
    /// the low byte `RAX` had just restored. Keeping only registers no other
    /// register contains makes the set both smaller and safe to replay in any
    /// order.
    ///
    /// Vector registers (`ZMM0`, `Q0`) are included: `RegisterState` carries
    /// anything wider than a `u64` as bytes, and they are read and written
    /// through the register space directly rather than through
    /// `read_register_u64`, which refuses them.
    ///
    /// Computed once per emulator: the containment filter is quadratic in
    /// the map size (x86-64 names around five hundred registers) and a
    /// snapshot is taken every `ttd_snapshot_interval` instructions.
    pub(super) fn snapshot_register_names(
        register_map: &std::collections::HashMap<String, (u64, u64, u32)>,
    ) -> Vec<String> {
        let entries: Vec<(&str, u64, u64, u32)> = register_map
            .iter()
            .map(|(name, &(space, offset, size))| (name.as_str(), space, offset, size))
            .filter(|&(_, _, _, size)| size > 0)
            .collect();

        let mut names: Vec<String> = entries
            .iter()
            .filter(|&&(name, space, offset, size)| {
                !entries
                    .iter()
                    .any(|&(other, other_space, other_offset, other_size)| {
                        other_space == space
                        && other_offset <= offset
                        && offset + u64::from(size) <= other_offset + u64::from(other_size)
                        // A strictly larger register, or an equal-sized alias
                        // whose name sorts first, so exactly one of a pair of
                        // aliases survives.
                        && (other_size > size || (other_size == size && other < name))
                    })
            })
            .map(|&(name, _, _, _)| name.to_string())
            .collect();
        // The map is a `HashMap`; a snapshot's contents must not depend on
        // its iteration order.
        names.sort_unstable();
        names
    }

    /// Make a call to an import no stub answers stop the run
    /// ([`RunOutcome::Unimplemented`]) instead of returning 0 from it.
    ///
    /// A debugger turns this on: a value nothing computed, handed to the
    /// program as if a library had, is a wrong state the user would debug as
    /// the program's. Off by default, where a run that goes on past the gap
    /// (and counts it in [`crate::metrics`]'s HLE misses) is the better
    /// answer. The stop leaves the machine at the import, so resuming
    /// dispatches it again and stops again.
    pub fn set_strict_hle(&mut self, on: bool) {
        self.strict_hle = on;
    }

    /// Whether [`Self::set_strict_hle`] is on.
    pub fn strict_hle(&self) -> bool {
        self.strict_hle
    }
}
