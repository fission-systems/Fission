use super::Emulator;
use super::types::{HOST_STDIN_EINTR_RETRIES, HostStdinError, IS_INTERRUPTED};
use anyhow::Result;

impl Emulator {
    /// The syscall number the guest asked for, in the registry's numbering.
    ///
    /// `None` means the architecture's number has no counterpart -- an honest
    /// "unknown syscall", and better than translating it into an unrelated one.
    pub fn syscall_number(&mut self) -> Option<u64> {
        let abi = crate::os::linux::syscall_conv::SyscallAbi::try_for_arch(&self.arch)?;
        let raw = self.read_register_u64(abi.number).unwrap_or(0);
        abi.canonical_number(raw)
    }

    /// The raw number the guest put in the number register, for reporting.
    pub fn raw_syscall_number(&mut self) -> u64 {
        let Some(abi) = crate::os::linux::syscall_conv::SyscallAbi::try_for_arch(&self.arch) else {
            return 0;
        };
        self.read_register_u64(abi.number).unwrap_or(0)
    }

    /// Argument `n` of the syscall in progress.
    ///
    /// Not the same as [`Self::read_arg`]: a syscall's registers are not its
    /// architecture's *call* registers. x86-64 passes the fourth argument in
    /// `R10` here and `RCX` there, because `syscall` clobbers `RCX`.
    pub fn syscall_arg(&mut self, n: usize) -> u64 {
        let Some(abi) = crate::os::linux::syscall_conv::SyscallAbi::try_for_arch(&self.arch) else {
            return 0;
        };
        if n >= abi.register_arg_count() {
            return self.read_syscall_stack_arg(&abi, n).unwrap_or(0);
        }
        abi.args
            .get(n)
            .and_then(|reg| self.read_register_u64(reg).ok())
            .unwrap_or(0)
    }

    /// Argument `n` of a syscall whose ABI passes it on the user stack.
    fn read_syscall_stack_arg(
        &mut self,
        abi: &crate::os::linux::syscall_conv::SyscallAbi,
        n: usize,
    ) -> Option<u64> {
        let offset = abi.stack_arg_offset(n)?;
        let width = usize::from(self.arch.pointer_size).min(8);
        let sp = self.read_stack_pointer();
        let ram = self.state.ram_space();
        let bytes = self
            .state
            .read_space(ram, sp.checked_add(offset)?, width)
            .ok()?;
        Some(crate::pcode::state::decode_u64(
            &bytes,
            self.state.spaces_layout.big_endian,
        ))
    }

    /// All six argument registers, for a report.
    pub fn syscall_args(&mut self) -> [u64; 6] {
        let mut out = [0u64; 6];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = self.syscall_arg(i);
        }
        out
    }

    /// Where a syscall's result goes, encoding errors according to the guest
    /// ABI's [`crate::os::linux::syscall_conv::SyscallErrorConvention`].
    pub fn set_syscall_return(&mut self, value: u64) -> Result<()> {
        use crate::os::linux::syscall_conv::{SyscallAbi, SyscallErrorConvention};
        let abi = SyscallAbi::try_for_arch(&self.arch).ok_or_else(|| {
            anyhow::anyhow!(
                "no Linux syscall ABI registered for architecture `{}`",
                self.arch.name
            )
        })?;
        let errno = crate::os::linux::decode_linux_syscall_errno(value, self.arch.pointer_size);
        // The number the guest sees: MIPS and SPARC number errnos above 34
        // differently, so an unlisted one is an error here, not a wrong number.
        let guest_errno = match errno {
            Some(errno) if abi.error_convention != SyscallErrorConvention::NegativeErrno => {
                Some(abi.errno_to_guest(errno).ok_or_else(|| {
                    anyhow::anyhow!(
                        "errno {errno} has no number for the `{}` syscall ABI",
                        abi.abi_name
                    )
                })?)
            }
            _ => None,
        };
        match abi.error_convention {
            SyscallErrorConvention::NegativeErrno => self.write_register_u64(abi.result, value),
            SyscallErrorConvention::A3Flag => {
                if let Some(errno) = guest_errno {
                    self.write_register_u64("a3", 1)?;
                    self.write_register_u64(abi.result, errno)
                } else {
                    self.write_register_u64("a3", 0)?;
                    self.write_register_u64(abi.result, value)
                }
            }
            SyscallErrorConvention::PowerPcCr0So => {
                let cr0 = self.read_register_u64("cr0").unwrap_or(0);
                if let Some(errno) = guest_errno {
                    // `ppc_common.sinc`: setCrBit(cr0, 3, 1) sets bit 0 (0x01).
                    self.write_register_u64("cr0", cr0 | 0x01)?;
                    self.write_register_u64(abi.result, errno)
                } else {
                    self.write_register_u64("cr0", cr0 & !0x01)?;
                    self.write_register_u64(abi.result, value)
                }
            }
            SyscallErrorConvention::SparcCarryFlag => {
                let failed = u64::from(guest_errno.is_some());
                self.write_register_u64("i_cf", failed)?;
                // A 64-bit wrapper tests `%xcc`, whose condition reads `x_cf`.
                if self.arch.pointer_size == 8 {
                    self.write_register_u64("x_cf", failed)?;
                }
                self.write_register_u64(abi.result, guest_errno.unwrap_or(value))
            }
        }
    }

    /// Set the FS segment base, in both places that can be asked for it.
    ///
    /// Ghidra's x86 spec resolves `fs:[x]` in 32/64-bit mode by adding the
    /// `FS_OFFSET` *register*, not by calling the `segment` userop -- the
    /// userop is the 16-bit path. So a base kept only in `self.fs_base` is
    /// invisible to lifted code, which is how every 32-bit PE ended up
    /// reading `fs:[0x18]` as address 0x18.
    pub fn set_fs_base(&mut self, base: u64) {
        self.fs_base = base;
        let _ = self.write_register_u64("FS_OFFSET", base);
    }

    /// The same for GS, which is where 64-bit Windows keeps the TEB and
    /// 64-bit Linux keeps the thread pointer.
    pub fn set_gs_base(&mut self, base: u64) {
        self.gs_base = base;
        let _ = self.write_register_u64("GS_OFFSET", base);
    }

    /// Replace the host standard input that console reads fall through to
    /// (only consulted while [`Self::host_stdin`] is on).
    pub fn set_host_stdin_reader(&mut self, reader: Box<dyn std::io::Read + Send>) {
        self.host_stdin_reader = Some(reader);
    }

    /// One raw `read` from host standard input (injected reader or the
    /// process's own stdin), with no retry or error translation.
    fn host_stdin_read_raw(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use std::io::Read;
        match self.host_stdin_reader.as_mut() {
            Some(reader) => reader.read(buf),
            None => std::io::stdin().read(buf),
        }
    }

    /// Read once from host standard input into `buf`, under the guest errno
    /// policy in [`HostStdinError`].
    ///
    /// `Ok(0)` is end-of-file and nothing else: a failure is never reported as
    /// one. On `Err` no host byte was handed back, so the caller has nothing
    /// to commit and must leave guest memory, shadow memory and the stdin
    /// mock as they were.
    pub(crate) fn read_host_stdin(&mut self, buf: &mut [u8]) -> Result<usize, HostStdinError> {
        use fission_ttd::trace::{StdinOutcome, StdinPosition, StdinReplay};
        // Nothing to take, so nothing the stream could say: not an end of file.
        if buf.is_empty() {
            return Ok(0);
        }
        if !self.host_stdin_log_enabled {
            return self.read_host_stdin_live(buf);
        }
        let at = StdinPosition {
            bytes: self.host_stdin_consumed,
            outcomes: self.host_stdin_outcomes,
        };
        // A replay is fed what the stream returned the first time.
        match self.host_stdin_log.replay(at, buf.len()) {
            StdinReplay::Data(data) => {
                buf[..data.len()].copy_from_slice(data);
                self.host_stdin_consumed += data.len() as u64;
                return Ok(data.len());
            }
            StdinReplay::Outcome(outcome) => {
                self.host_stdin_outcomes += 1;
                return match outcome {
                    StdinOutcome::Eof => Ok(0),
                    StdinOutcome::Interrupted => Err(HostStdinError::Interrupted),
                    StdinOutcome::WouldBlock => Err(HostStdinError::WouldBlock),
                    StdinOutcome::Io => Err(HostStdinError::Io),
                };
            }
            StdinReplay::Live => {}
        }
        let result = self.read_host_stdin_live(buf);
        match &result {
            Ok(0) => {
                self.host_stdin_log.record_outcome(at, StdinOutcome::Eof);
                self.host_stdin_outcomes += 1;
            }
            Ok(n) => self.host_stdin_log.record_data(at, &buf[..*n]),
            Err(error) => {
                let outcome = match error {
                    HostStdinError::Interrupted => StdinOutcome::Interrupted,
                    HostStdinError::WouldBlock => StdinOutcome::WouldBlock,
                    HostStdinError::Io => StdinOutcome::Io,
                };
                self.host_stdin_log.record_outcome(at, outcome);
                self.host_stdin_outcomes += 1;
            }
        }
        result
    }

    /// One read of the host stream itself, with the retry and errno policy.
    fn read_host_stdin_live(&mut self, buf: &mut [u8]) -> Result<usize, HostStdinError> {
        let mut interrupted = 0usize;
        loop {
            match self.host_stdin_read_raw(buf) {
                Ok(n) if n <= buf.len() => {
                    self.host_stdin_consumed = self.host_stdin_consumed.saturating_add(n as u64);
                    return Ok(n);
                }
                Ok(n) => {
                    // `Read` promises `n <= buf.len()`; a reader that breaks it
                    // has not told us which bytes are real.
                    tracing::warn!(
                        claimed = n,
                        capacity = buf.len(),
                        "host stdin reader claimed more bytes than its buffer; reporting EIO"
                    );
                    return Err(HostStdinError::Io);
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                    interrupted += 1;
                    // A host signal is not a guest signal: retry, but a bounded
                    // number of times, and not at all once the run itself has
                    // been asked to stop.
                    if interrupted >= HOST_STDIN_EINTR_RETRIES
                        || IS_INTERRUPTED.load(std::sync::atomic::Ordering::Relaxed)
                    {
                        return Err(HostStdinError::Interrupted);
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    return Err(HostStdinError::WouldBlock);
                }
                Err(error) => {
                    tracing::warn!(%error, "host stdin read failed; reporting EIO");
                    return Err(HostStdinError::Io);
                }
            }
        }
    }

    /// Whether guest stdout should also be echoed to the host process.
    pub fn set_host_stdout_echo(&mut self, enabled: bool) {
        self.host_stdout = enabled;
    }

    /// Write bytes through the guest's virtual file system and echo standard
    /// output to the host when enabled. Guest stderr stays on host stderr.
    pub fn guest_write(
        &mut self,
        fd: u64,
        bytes: &[u8],
    ) -> std::result::Result<usize, crate::os::vfs::VfsError> {
        let written = self.vfs.write(fd, bytes)?;
        if written > 0 && !self.replay_quiet {
            match fd {
                1 if self.host_stdout => print!("{}", String::from_utf8_lossy(&bytes[..written])),
                2 => eprint!("{}", String::from_utf8_lossy(&bytes[..written])),
                _ => {}
            }
        }
        Ok(written)
    }

    /// Record bytes the guest wrote to its standard output, and echo them
    /// unless host stdout echo is disabled for this emulator.
    ///
    /// Recording matters more than echoing: for a program under examination
    /// the output *is* the evidence, and printing it straight to the host's
    /// terminal left nothing any caller could read back. The Linux syscall
    /// layer has always written through the simulated filesystem; the Windows
    /// stubs printed and forgot.
    pub fn guest_stdout(&mut self, bytes: &[u8]) {
        let _ = self.guest_write(1, bytes);
    }

    /// What the guest wrote to its standard error.
    ///
    /// Separate from stdout because the difference is information: a program
    /// under analysis that prints a diagnostic and one that prints a result
    /// are doing different things, and a single merged stream loses which was
    /// which.
    pub fn guest_stderr(&mut self, bytes: &[u8]) {
        let _ = self.guest_write(2, bytes);
    }

    /// Everything the guest has written to its standard output so far.
    pub fn guest_stdout_bytes(&self) -> Vec<u8> {
        self.vfs
            .file_size(1)
            .and_then(|len| self.vfs.peek(1, 0, len).ok())
            .unwrap_or_default()
    }

    /// Everything the guest has written to its standard error so far.
    pub fn guest_stderr_bytes(&self) -> Vec<u8> {
        self.vfs
            .file_size(2)
            .and_then(|len| self.vfs.peek(2, 0, len).ok())
            .unwrap_or_default()
    }

    /// Up to `limit` bytes of whatever stands in for standard input: the
    /// mock if there is one, the host's stdin if that was asked for, and
    /// end-of-file otherwise.
    pub fn guest_stdin(&mut self, limit: usize) -> Vec<u8> {
        // With the host's stdin behind it, the buffer holds only bytes put back
        // by [`Self::unread_guest_stdin`]: once read, the host is next.
        if let Some(buffer) = self.stdin_buffer.as_mut()
            && !(buffer.is_empty() && self.host_stdin)
        {
            let take = limit.min(buffer.len());
            return buffer.drain(..take).collect();
        }
        if !self.host_stdin || limit == 0 {
            return Vec::new();
        }
        let mut data = vec![0u8; limit.min(0x10_0000)];
        match self.read_host_stdin(&mut data) {
            Ok(n) => {
                data.truncate(n);
                data
            }
            // The Windows console/CRT callers of this have no error channel
            // yet, so a failure still reaches them as no data; it is logged
            // by `read_host_stdin`. The Linux `read` path does not come
            // through here and reports the errno.
            Err(_) => Vec::new(),
        }
    }

    /// Put bytes that were read but not used back at the front of standard
    /// input, for the next reader.
    pub fn unread_guest_stdin(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        match self.stdin_buffer.as_mut() {
            Some(buffer) => {
                buffer.splice(0..0, bytes.iter().copied());
            }
            None => {
                self.stdin_buffer = Some(bytes.to_vec());
            }
        }
    }

    /// The live calls, outermost first ([`crate::call_stack`]).
    pub fn call_stack(&self) -> &[crate::call_stack::CallFrame] {
        self.call_stack.frames()
    }

    /// How many outermost frames [`Self::call_stack`] no longer holds because
    /// the stack grew past [`crate::call_stack::MAX_CALL_STACK_FRAMES`]. The
    /// stack's depth is `call_stack().len()` plus this.
    pub fn call_stack_dropped(&self) -> u64 {
        self.call_stack.dropped()
    }

    /// Whether this guest keeps a call's return address in a register (ARM,
    /// AArch64, RISC-V) rather than on the stack (x86).
    fn returns_through_link_register(&self) -> bool {
        self.arch.cc.return_addr_reg().is_some()
    }

    /// A p-code `CALL`/`CALLIND` at `site` went to `target`.
    pub(crate) fn note_call(&mut self, site: u64, return_address: u64, target: u64) {
        let sp_after_call = self.read_stack_pointer();
        self.call_stack.push(crate::call_stack::CallFrame {
            callee: target,
            call_site: site,
            return_address,
            sp_after_call,
            procedure: None,
            origin: crate::call_stack::FrameOrigin::Call,
        });
    }

    /// Control was transferred to `target` other than by a call: a taken
    /// branch, a return, a stub's simulated return.
    pub(crate) fn note_transfer(&mut self, target: u64) {
        // Most taken branches return to no frame: answer those before
        // reading the stack pointer, which runs on every one of them.
        if !self.call_stack.may_return_to(target) {
            return;
        }
        let sp = self.read_stack_pointer();
        let link_register = self.returns_through_link_register();
        self.call_stack.transfer(target, sp, link_register);
    }

    /// Where a callee entered now would find its return address: the link
    /// register (plus the ABI's offset), or the ABI's stack slot.
    fn return_slot(&mut self) -> Option<u64> {
        match self.arch.cc.return_addr_reg() {
            Some(reg) => self
                .read_register_u64(reg)
                .ok()
                .map(|link| link.wrapping_add(self.arch.cc.return_addr_offset())),
            None => {
                let sp = self
                    .read_stack_pointer()
                    .wrapping_add(self.arch.cc.return_slot_offset());
                let width = usize::from(self.arch.pointer_size).min(8);
                let ram = self.state.ram_space();
                let bytes = self.state.read_space_readonly(ram, sp, width).ok()?;
                Some(crate::pcode::state::decode_u64(
                    &bytes,
                    self.state.spaces_layout.big_endian,
                ))
            }
        }
    }

    /// An HLE stub (its call's frame `stub_frame`) sent control to `target`.
    pub(super) fn note_stub_jump(&mut self, stub_frame: Option<usize>, target: u64) {
        let sp = self.read_stack_pointer();
        let return_slot = self.return_slot();
        let link_register = self.returns_through_link_register();
        let procedure = (target >= self.magic_range.0 && target < self.magic_range.1)
            .then(|| self.os.resolve_stub(&self.binary, target))
            .flatten();
        let fallback_site = self.current_instruction_pc();
        self.call_stack.stub_jump(
            stub_frame,
            target,
            sp,
            return_slot,
            link_register,
            fallback_site,
            procedure,
        );
    }

    /// Address of the guest's `errno` cell: one 4-byte, zero-initialised slot
    /// from the guest heap, allocated on first use and stable afterwards.
    pub fn errno_address(&mut self) -> Result<u64> {
        if let Some(address) = self.errno_cell {
            return Ok(address);
        }
        let address = self.heap_alloc(4)?;
        self.errno_cell = Some(address);
        self.set_errno(0)?;
        Ok(address)
    }

    /// Store `value` in the guest's `errno` cell.
    pub fn set_errno(&mut self, value: i32) -> Result<()> {
        let address = self.errno_address()?;
        let bytes = crate::pcode::state::encode_u64(
            value as u32 as u64,
            4,
            self.state.spaces_layout.big_endian,
        );
        self.hle_write(address, &bytes[..4])
    }

    /// Guest-visible scratch: `len` writable bytes at an address the guest
    /// can read from.
    ///
    /// Some userops answer with a pointer rather than a value -- x86's
    /// `CPUID` is defined as `tmpptr = cpuid_<leaf>(EAX)` followed by four
    /// reads from `tmpptr` -- so there has to be somewhere real to point at.
    /// One page, mapped once, handed out in order; a run that asks for more
    /// than a page's worth gets `None` rather than a wrapped pointer into
    /// somebody else's answer.
    pub fn scratch_bytes(&mut self, len: u64) -> Option<u64> {
        use crate::pcode::page_map::prot;
        const SCRATCH_LEN: u64 = 0x1000;

        let (base, used) = match self.scratch {
            Some(existing) => existing,
            None => {
                let base = self.state.page_map.mmap_anon(SCRATCH_LEN, prot::RW);
                if base == 0 {
                    return None;
                }
                (base, 0)
            }
        };
        if used + len > SCRATCH_LEN {
            return None;
        }
        self.scratch = Some((base, used + len));
        Some(base + used)
    }

    // ── Register I/O ─────────────────────────────────────────────────────────

    /// Where the register called `name` lives, ignoring ASCII case.
    ///
    /// The map holds every register the language names -- hundreds on
    /// x86-64 -- and a case-insensitive scan of all of them cost ~10k host
    /// instructions per access, more than interpreting a guest instruction.
    /// Callers name registers in the map's own case or in its upper case
    /// (`arch` tables say `rsp`, Sleigh says `RSP`), so both are looked up
    /// directly first; the scan stays for anything else.
    pub(crate) fn register_location(&self, name: &str) -> Result<(u64, u64, u32)> {
        if let Some(v) = self.register_map.get(name) {
            return Ok(*v);
        }
        let mut upper = [0u8; 32];
        if name.len() <= upper.len() {
            let upper = &mut upper[..name.len()];
            upper.copy_from_slice(name.as_bytes());
            upper.make_ascii_uppercase();
            if let Some(v) = std::str::from_utf8(upper)
                .ok()
                .and_then(|u| self.register_map.get(u))
            {
                return Ok(*v);
            }
        }
        self.register_map
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| *v)
            .ok_or_else(|| anyhow::anyhow!("Register {} not found in register_map", name))
    }

    pub fn read_register_u64(&mut self, name: &str) -> Result<u64> {
        let (space_id, offset, size) = self.register_location(name)?;

        if size > 8 {
            anyhow::bail!(
                "Register {} is too large to read as u64 (size={})",
                name,
                size
            );
        }

        self.state.read_space_u64(space_id, offset, size as usize)
    }

    pub fn write_register_u64(&mut self, name: &str, val: u64) -> Result<()> {
        let (space_id, offset, size) = self.register_location(name)?;

        if size > 8 {
            anyhow::bail!(
                "Register {} is too large to write as u64 (size={})",
                name,
                size
            );
        }

        let len = size as usize;
        let bytes = crate::pcode::state::encode_u64(val, len, self.state.spaces_layout.big_endian);
        self.state.write_space(space_id, offset, &bytes[..len])
    }

    // ── Arch-agnostic CC convenience helpers ─────────────────────────────────
    // These avoid the borrow-checker conflict that arises when calling
    // `emu.arch.cc.method(emu, ...)` — both borrows of `emu` would be live.

    /// Read the `index`-th integer argument according to `arch.cc`.
    pub fn read_arg(&mut self, index: usize) -> Result<u64> {
        let regs = self.arch.cc.arg_regs();
        if index < regs.len() {
            let reg = regs[index];
            self.read_register_u64(reg)
        } else {
            let n = index - regs.len();
            let stack_off = self.arch.cc.stack_arg_offset(n);
            let ptr_size = self.arch.pointer_size as usize;
            let sp_reg = self.arch.sp_reg;
            let sp = self.read_register_u64(sp_reg)?;
            let ram = self.state.ram_space();
            let bytes = self
                .state
                .read_space(ram, sp.wrapping_add(stack_off), ptr_size)?;
            Ok(crate::pcode::state::decode_u64(
                &bytes,
                self.state.spaces_layout.big_endian,
            ))
        }
    }

    /// Set up a call the guest is about to land in: `args` where this guest's
    /// calling convention passes them, and `return_to` where it keeps the
    /// return address.
    ///
    /// For use at the moment a call has just been made -- so on a
    /// stack-return architecture the stack pointer is at the return-address
    /// slot, with stack arguments above it, and on a link-register one the
    /// address goes in that register.
    ///
    /// `return_to` must fit this guest's pointer: written truncated, the
    /// callee would return somewhere else than the caller is waiting at.
    ///
    /// Refused where the convention's frame is not modelled
    /// ([`CallingConvention::models_call_frame`](crate::arch::CallingConvention::models_call_frame)).
    pub fn set_call_frame(&mut self, args: &[u64], return_to: u64) -> Result<()> {
        if !self.arch.cc.models_call_frame() {
            anyhow::bail!(
                "cannot call a function on {}: its call frame is not modelled",
                self.arch.name
            );
        }
        let width = usize::from(self.arch.pointer_size).min(8);
        if width < 8 && return_to >> (width * 8) != 0 {
            anyhow::bail!(
                "return address 0x{return_to:x} does not fit this guest's {width}-byte pointer"
            );
        }
        // Register names are `'static`, so they outlive this borrow of `arch`.
        let regs: Vec<&'static str> = self.arch.cc.arg_regs().to_vec();
        let sp = self.read_register_u64(self.arch.sp_reg)?;
        let ram = self.state.ram_space();
        let big_endian = self.state.spaces_layout.big_endian;
        for (index, &value) in args.iter().enumerate() {
            match regs.get(index) {
                Some(reg) => self.write_register_u64(reg, value)?,
                None => {
                    let offset = self.arch.cc.stack_arg_offset(index - regs.len());
                    let encoded = crate::pcode::state::encode_u64(value, width, big_endian);
                    self.state
                        .write_space(ram, sp.wrapping_add(offset), &encoded[..width])?;
                }
            }
        }
        match self.arch.cc.return_addr_reg() {
            // The callee returns to the link plus the ABI's offset
            // (MicroBlaze `rtsd r15, 8`), so the link holds `return_to` less it.
            Some(reg) => self.write_register_u64(
                reg,
                return_to.wrapping_sub(self.arch.cc.return_addr_offset()),
            )?,
            None => {
                let encoded = crate::pcode::state::encode_u64(return_to, width, big_endian);
                self.state.write_space(ram, sp, &encoded[..width])?;
            }
        }
        Ok(())
    }

    /// Write `value` to the return-value register according to `arch.cc`.
    pub fn write_return_val(&mut self, value: u64) -> Result<()> {
        let reg = self.arch.cc.return_reg();
        self.write_register_u64(reg, value)?;
        for &mirror in self.arch.cc.return_reg_mirrors() {
            self.write_register_u64(mirror, value)?;
        }
        Ok(())
    }

    /// Write the return register and attach a symbolic expression to all of
    /// its bytes (symbolic shadow mode only). The concrete `value` must be
    /// the concrete evaluation of `expr`; this keeps the HLE result coherent
    /// for both concrete and symbolic readers.
    pub fn write_return_val_symbolic(
        &mut self,
        value: u64,
        expr: fission_solver::SymExpr,
    ) -> Result<()> {
        self.write_return_val(value)?;
        if !matches!(self.shadow_mode, crate::observe::ShadowMode::Symbolic) {
            return Ok(());
        }
        let reg = self.arch.cc.return_reg();
        let (space, offset, size) = self.register_location(reg)?;
        let width = crate::bit_width_from_byte_size(size);
        let current = expr.get_bit_width();
        let expr = if current == width {
            expr
        } else if current < width {
            fission_solver::SymExpr::Concat(
                Box::new(fission_solver::SymExpr::new_const(0, width - current)),
                Box::new(expr),
            )
        } else {
            fission_solver::SymExpr::Extract {
                expr: Box::new(expr),
                lsb: 0,
                size: width,
            }
        };
        let node = self.solver.register_node(expr);
        for i in 0..u64::from(size) {
            self.state.set_shadow_memory(space, offset + i, node);
        }
        Ok(())
    }

    /// Mark an arbitrary guest RAM range as symbolic.
    ///
    /// Each byte gets a fresh 8-bit solver variable named
    /// `{prefix}_{address}`. Returns the number of bytes marked. This is the
    /// general source API behind stdin; callers can mark loaded argv/file
    /// buffers too (see `sandbox --sym-range`).
    pub fn symbolize_range(&mut self, addr: u64, len: usize, prefix: &str) -> usize {
        if matches!(self.shadow_mode, crate::observe::ShadowMode::Taint) || len == 0 {
            return 0;
        }
        let ram = self.state.ram_space();
        let mut marked = 0usize;
        for i in 0..len {
            let Some(at) = addr.checked_add(i as u64) else {
                break;
            };
            let node = self.solver.register_var(format!("{prefix}_{at}"), 8);
            self.state.set_shadow_memory(ram, at, node);
            marked += 1;
        }
        marked
    }

    /// Simulate a function return: restore PC from the return address
    /// (link register or top of stack, depending on `arch.cc`), and adjust SP
    /// by `ptr_size + self.arch.cc.callee_pop_bytes(func_name)`.
    pub fn simulate_return_for(&mut self, func_name: &str) -> Result<()> {
        let ptr_size = self.arch.pointer_size as usize;
        if let Some(lr) = self.arch.cc.return_addr_reg() {
            let ret_addr = self.read_register_u64(lr)?;
            self.pc = ret_addr.wrapping_add(self.arch.cc.return_addr_offset());
        } else {
            let sp_reg = self.arch.sp_reg;
            let sp = self.read_register_u64(sp_reg)?;
            let ram = self.state.ram_space();
            let slot = sp.wrapping_add(self.arch.cc.return_slot_offset());
            let bytes = self.state.read_space(ram, slot, ptr_size)?;
            let ret_addr =
                crate::pcode::state::decode_u64(&bytes, self.state.spaces_layout.big_endian);
            self.pc = ret_addr;
            let extra_pop = self.arch.cc.callee_pop_bytes(func_name);
            self.write_register_u64(sp_reg, sp + ptr_size as u64 + extra_pop)?;
        }
        Ok(())
    }

    /// Simulate a function return: restore PC from the return address
    /// (link register or top of stack, depending on `arch.cc`).
    pub fn simulate_return(&mut self) -> Result<()> {
        let resolved = if self.pc >= self.magic_range.0 && self.pc < self.magic_range.1 {
            self.os.resolve_stub(&self.binary, self.pc)
        } else {
            None
        };
        self.simulate_return_for(resolved.as_deref().unwrap_or(""))
    }
}
