pub mod abi;
pub mod dynlink;
pub mod image_info;
pub mod irelative;
pub mod libc;
pub mod loader;
pub(crate) mod parisc;
pub mod process_io;
pub mod signal;
pub mod stdio;
pub mod syscall;
pub mod syscall_abi;
pub mod syscall_conv;
pub mod task;

pub use dynlink::{DynlinkInfo, DynlinkMode};
pub use image_info::{ImageInfo, ProcessArgs};
pub use signal::{DeliverResult, SigAction, SignalState};
pub use stdio::LinuxStdio;
pub use task::{GuestProcessIdentity, GuestProcessLifecycle, LinuxProcessCapabilities};

use crate::core::Emulator;
use crate::os::env::{HleResult, OsEnvironment};
use crate::os::procedure::SimOS;
use crate::pcode::state::MachineState;
use anyhow::Result;

/// `value` as the `width` low bytes of a guest word, in the guest's byte
/// order (`width` at most 8).
pub(crate) fn guest_bytes(emu: &Emulator, value: u64, width: usize) -> Vec<u8> {
    let width = width.min(8);
    crate::pcode::state::encode_u64(value, width, emu.state.spaces_layout.big_endian)[..width]
        .to_vec()
}

/// `value` as a C `long` / pointer of the guest, in its byte order. Linux
/// is ILP32 or LP64, so `long`, `time_t` and `size_t` are as wide as a
/// pointer: four bytes on a 32-bit guest, where writing eight overruns the
/// caller's field into the next one.
pub(crate) fn guest_word(emu: &Emulator, value: u64) -> Vec<u8> {
    guest_bytes(emu, value, usize::from(emu.arch.pointer_size))
}

/// The guest word in `bytes` (at most 8 of them), in the guest's byte order.
pub(crate) fn guest_load(emu: &Emulator, bytes: &[u8]) -> u64 {
    crate::pcode::state::decode_u64(bytes, emu.state.spaces_layout.big_endian)
}
use fission_loader::loader::LoadedBinary;

/// The wall-clock second a guest starts at. Fixed, so runs repeat.
pub(crate) const GUEST_EPOCH_SECONDS: u64 = 1_700_000_000;

pub const MAGIC_BASE: u64 = 0xFFFFFFF100000000;
pub const MAGIC_BASE_32: u64 = 0x7FFF_0000;
pub const MAGIC_SPAN: u64 = 0x1_0000;
/// 64-bit HLE/trampoline range (the default `OsEnvironment` range). It also
/// holds the lazy-PLT markers (`0xFFFFFFF1_8000_0000`) and resolver stub, so
/// it is deliberately wider than the import trampoline table itself.
const MAGIC_RANGE_64: (u64, u64) = (0xFFFF_FFF0_0000_0000, u64::MAX);
const MAGIC_RANGE_32: (u64, u64) = (MAGIC_BASE_32, MAGIC_BASE_32 + MAGIC_SPAN);
/// Synthetic return target after `__libc_start_main` → main; HLE as `exit(RAX)`.
/// Mirrors `POST_MAIN_EXIT_STUB_32` right above `PLT_RESOLVER_STUB`, outside
/// the import trampoline range (`MAGIC_BASE + i * 8`).
pub const POST_MAIN_EXIT_STUB: u64 = 0xFFFFFFF1_FFFF_FFF8;
pub const POST_MAIN_EXIT_STUB_32: u64 = 0x7FFF_FFF8;

/// Linux ELF execution environment.
///
/// - Import patching: overwrites GOT slots for PLT-reachable symbols.
/// - Optional lazy PLT: GOT holds markers until first call binds the slot.
/// - HLE dispatch: emulates libc functions and syscalls using SimProcedures.
pub struct LinuxEnv {
    pub simos: std::sync::Arc<SimOS>,
    /// Deferred PLT/GOT binding table (when `FISSION_LAZY_BIND=1`).
    pub plt_lazy: std::sync::Mutex<Option<dynlink::PltLazyTable>>,
    /// Cooperative Linux guest tasks; guest execution still uses one host thread.
    task_scheduler: std::sync::Mutex<task::LinuxTaskScheduler>,
    /// Trampoline range selected by `patch_imports` for the guest's bitness.
    magic_range: std::sync::Mutex<(u64, u64)>,
}

impl LinuxEnv {
    pub fn new() -> Self {
        Self::with_process_identity(GuestProcessIdentity::default())
    }

    fn shared_simos() -> std::sync::Arc<SimOS> {
        static SIMOS: std::sync::OnceLock<std::sync::Arc<SimOS>> = std::sync::OnceLock::new();
        std::sync::Arc::clone(SIMOS.get_or_init(|| std::sync::Arc::new(Self::build_simos())))
    }

    pub fn with_process_identity(identity: GuestProcessIdentity) -> Self {
        Self {
            simos: Self::shared_simos(),
            plt_lazy: std::sync::Mutex::new(None),
            task_scheduler: std::sync::Mutex::new(task::LinuxTaskScheduler::with_process_identity(
                identity,
            )),
            magic_range: std::sync::Mutex::new(MAGIC_RANGE_64),
        }
    }

    fn build_simos() -> SimOS {
        let mut simos = SimOS::new();

        // Register Libc Procedures
        simos.register_procedure("malloc", Box::new(libc::Malloc));
        simos.register_procedure("calloc", Box::new(libc::Calloc));
        simos.register_procedure("free", Box::new(libc::Free));
        simos.register_procedure("strlen", Box::new(libc::Strlen));
        simos.register_procedure("strcmp", Box::new(libc::Strcmp));
        simos.register_procedure("strncmp", Box::new(libc::Strncmp));
        simos.register_procedure("strchr", Box::new(libc::Strchr));
        simos.register_procedure("strcpy", Box::new(libc::Strcpy));
        simos.register_procedure("__strcpy_chk", Box::new(libc::StrcpyChk));
        simos.register_procedure("__strncpy_chk", Box::new(libc::StrncpyChk));
        simos.register_procedure("strcat", Box::new(libc::Strcat));
        simos.register_procedure("__strcat_chk", Box::new(libc::StrcatChk));
        simos.register_procedure("rindex", Box::new(libc::Rindex));
        simos.register_procedure("strrchr", Box::new(libc::Rindex));
        simos.register_procedure("strtol", Box::new(libc::Strtol));
        simos.register_procedure("atoi", Box::new(libc::Atoi));
        simos.register_procedure("isatty", Box::new(libc::Isatty));
        simos.register_procedure("signal", Box::new(libc::Signal));
        simos.register_procedure("__fprintf_chk", Box::new(stdio::FprintfChk));
        simos.register_procedure("__vfprintf_chk", Box::new(stdio::VfprintfChk));
        simos.register_procedure("fprintf", Box::new(stdio::Fprintf));
        simos.register_procedure("scanf", Box::new(stdio::Scanf));
        simos.register_procedure("__isoc99_scanf", Box::new(stdio::Scanf));
        simos.register_procedure("__isoc23_scanf", Box::new(stdio::Scanf));
        simos.register_procedure("fgets", Box::new(stdio::Fgets));
        simos.register_procedure("getchar", Box::new(stdio::Getchar));
        simos.register_procedure("gets", Box::new(stdio::Gets));
        simos.register_procedure("fputs", Box::new(stdio::Fputs));
        simos.register_procedure("fwrite", Box::new(stdio::Fwrite));
        simos.register_procedure("putc", Box::new(stdio::Fputc));
        simos.register_procedure("fputc", Box::new(stdio::Fputc));
        simos.register_procedure("fflush", Box::new(stdio::Fflush));
        simos.register_procedure("perror", Box::new(stdio::Perror));
        simos.register_procedure("memcmp", Box::new(libc::Memcmp));
        // Clang lowers `memcmp(...) == 0` to `bcmp`, whose contract is only
        // zero vs non-zero; memcmp's answer satisfies it.
        simos.register_procedure("bcmp", Box::new(libc::Memcmp));
        simos.register_procedure("memcpy", Box::new(libc::Memcpy));
        simos.register_procedure("__memcpy_chk", Box::new(libc::MemcpyChk));
        simos.register_procedure("memmove", Box::new(libc::Memmove));
        simos.register_procedure("memset", Box::new(libc::Memset));
        simos.register_procedure("__memset_chk", Box::new(libc::MemsetChk));
        simos.register_procedure("mmap", Box::new(libc::Mmap));
        simos.register_procedure("puts", Box::new(libc::Puts));
        simos.register_procedure("printf", Box::new(libc::Printf));
        simos.register_procedure("__printf_chk", Box::new(libc::PrintfChk));
        simos.register_procedure("__sprintf_chk", Box::new(libc::SprintfChk));
        simos.register_procedure("snprintf", Box::new(libc::Snprintf));
        simos.register_procedure("__snprintf_chk", Box::new(libc::SnprintfChk));
        simos.register_procedure("stat", Box::new(libc::Stat::Plain));
        simos.register_procedure("open", Box::new(libc::Open));
        simos.register_procedure("open64", Box::new(libc::Open));
        simos.register_procedure("close", Box::new(libc::Close));
        simos.register_procedure("fstat", Box::new(libc::Fstat::Plain));
        simos.register_procedure("fstat64", Box::new(libc::Fstat::LargeFile));
        simos.register_procedure("__fxstat", Box::new(libc::Fstat::Versioned));
        simos.register_procedure("__fxstat64", Box::new(libc::Fstat::Versioned64));
        simos.register_procedure("lseek", Box::new(libc::Lseek));
        // glibc: __xstat(ver, path, buf).
        simos.register_procedure("__xstat", Box::new(libc::Stat::Versioned));
        simos.register_procedure("__xstat64", Box::new(libc::Stat::Versioned64));
        // The VFS has no symlinks, so lstat answers exactly as stat.
        simos.register_procedure("__lxstat", Box::new(libc::Stat::Versioned));
        simos.register_procedure("__lxstat64", Box::new(libc::Stat::Versioned64));
        simos.register_procedure("unlink", Box::new(libc::Unlink));
        for name in ["utime", "utimes", "chmod", "chown", "lchown"] {
            simos.register_procedure(name, Box::new(libc::MetadataNoop));
        }
        simos.register_procedure("opendir", Box::new(libc::Opendir));
        simos.register_procedure("readdir", Box::new(libc::Readdir));
        simos.register_procedure("readdir64", Box::new(libc::Readdir));
        simos.register_procedure("closedir", Box::new(libc::Closedir));
        simos.register_procedure("read", Box::new(libc::Read));
        simos.register_procedure("getline", Box::new(libc::Getline));
        simos.register_procedure("write", Box::new(libc::Write));
        simos.register_procedure("exit", Box::new(libc::Exit));
        simos.register_procedure("_exit", Box::new(libc::Exit));
        // Dynamic CRT without ld.so: start_main → JumpTo(main); GOT already HLE-patched.
        simos.register_procedure("__libc_start_main", Box::new(libc::LibcStartMain));
        simos.register_procedure("__stack_chk_fail", Box::new(libc::StackChkFail));
        simos.register_procedure("__stack_chk_fail_local", Box::new(libc::StackChkFail));
        simos.register_procedure("__libc_csu_init", Box::new(libc::NopOk));
        simos.register_procedure("__libc_csu_fini", Box::new(libc::NopOk));
        simos.register_procedure("_init", Box::new(libc::NopOk));
        simos.register_procedure("_fini", Box::new(libc::NopOk));
        simos.register_procedure("__cxa_atexit", Box::new(libc::NopOk));
        simos.register_procedure("__cxa_finalize", Box::new(libc::NopOk));
        simos.register_procedure("atexit", Box::new(libc::NopOk));
        simos.register_procedure("__errno_location", Box::new(libc::ErrnoLocation));

        // Register Syscalls (x86-64 Linux numbers)
        simos.register_syscall(0, Box::new(syscall::SysRead));
        simos.register_syscall(1, Box::new(syscall::SysWrite));
        simos.register_syscall(2, Box::new(syscall::SysOpen));
        simos.register_syscall(3, Box::new(syscall::SysClose));
        simos.register_syscall(5, Box::new(syscall::SysFstat));
        simos.register_syscall(8, Box::new(syscall::SysLseek));
        simos.register_syscall(9, Box::new(syscall::SysMmap));
        simos.register_syscall(10, Box::new(syscall::SysMprotect));
        simos.register_syscall(11, Box::new(syscall::SysMunmap));
        simos.register_syscall(12, Box::new(syscall::SysBrk));
        simos.register_syscall(13, Box::new(syscall::SysRtSigaction));
        simos.register_syscall(14, Box::new(syscall::SysRtSigprocmask));
        simos.register_syscall(15, Box::new(syscall::SysRtSigreturn));
        simos.register_syscall(16, Box::new(syscall::SysIoctl));
        simos.register_syscall(62, Box::new(syscall::SysKill));
        simos.register_syscall(200, Box::new(syscall::SysTkill));
        simos.register_syscall(20, Box::new(syscall::SysWritev));
        simos.register_syscall(21, Box::new(syscall::SysAccess));
        simos.register_syscall(24, Box::new(syscall::SysSchedYield));
        simos.register_syscall(60, Box::new(syscall::SysExit));
        simos.register_syscall(63, Box::new(syscall::SysUname));
        simos.register_syscall(96, Box::new(syscall::SysGettimeofday));
        simos.register_syscall(267, Box::new(syscall::SysReadlinkat));
        simos.register_syscall(102, Box::new(syscall::SysGetuid));
        simos.register_syscall(104, Box::new(syscall::SysGetgid));
        simos.register_syscall(107, Box::new(syscall::SysGeteuid));
        simos.register_syscall(108, Box::new(syscall::SysGetegid));
        simos.register_syscall(158, Box::new(syscall::SysArchPrctl));
        simos.register_syscall(186, Box::new(syscall::SysGettid));
        simos.register_syscall(201, Box::new(syscall::SysTime));
        simos.register_syscall(202, Box::new(syscall::SysFutex));
        simos.register_syscall(218, Box::new(syscall::SysSetTidAddress));
        simos.register_syscall(228, Box::new(syscall::SysClockGettime));
        simos.register_syscall(231, Box::new(syscall::SysExit)); // exit_group
        simos.register_syscall(257, Box::new(syscall::SysOpenat));
        simos.register_syscall(262, Box::new(syscall::SysNewfstatat));
        simos.register_syscall(302, Box::new(syscall::SysPrlimit64));
        simos.register_syscall(318, Box::new(syscall::SysGetrandom));
        for (number, procedure) in [
            (
                7,
                Box::new(process_io::SysPoll) as Box<dyn crate::os::procedure::SimProcedure>,
            ),
            (23, Box::new(process_io::SysSelect)),
            (28, Box::new(process_io::SysMadvise)),
            (72, Box::new(process_io::SysFcntl)),
            (89, Box::new(syscall::SysReadlink)),
            (99, Box::new(process_io::SysSysinfo)),
            (131, Box::new(process_io::SysSigaltstack)),
            (204, Box::new(process_io::SysSchedGetaffinity)),
            (270, Box::new(process_io::SysPselect6)),
            (271, Box::new(process_io::SysPpoll)),
        ] {
            simos.register_syscall(number, procedure);
        }

        simos
    }

    /// Answer canonical syscall `second` into `register`. It goes first, so
    /// the call the guest made still writes the result and error flag last.
    fn answer_second_result(
        &self,
        emu: &mut Emulator,
        result: &str,
        register: &str,
        second: u64,
    ) -> Result<()> {
        match self.dispatch_guest_task_syscall(emu, second) {
            Some(res) => {
                res?;
            }
            None => {
                let proc = self
                    .simos
                    .syscalls
                    .get(&second)
                    .ok_or_else(|| anyhow::anyhow!("no handler for syscall {second}"))?;
                proc.run(emu)?;
            }
        }
        let value = emu.read_register_u64(result)?;
        emu.write_register_u64(register, value)
    }

    pub fn process_identity(&self) -> GuestProcessIdentity {
        self.task_scheduler
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .process_identity()
    }

    pub fn process_lifecycle(&self) -> GuestProcessLifecycle {
        self.task_scheduler
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .lifecycle()
    }

    pub fn process_capabilities(&self) -> LinuxProcessCapabilities {
        self.task_scheduler
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .capabilities()
    }

    /// Install a lazy PLT table (called after shared-lib load when lazy bind is on).
    pub fn set_plt_lazy(&self, table: dynlink::PltLazyTable) {
        *self.plt_lazy.lock().unwrap_or_else(|e| e.into_inner()) = Some(table);
    }

    fn dispatch_guest_task_syscall(
        &self,
        emu: &mut Emulator,
        syscall: u64,
    ) -> Option<Result<HleResult>> {
        if !matches!(
            syscall,
            14 | 15
                | 24
                | 35
                | 39
                | 56
                | 60
                | 62
                | 110
                | 111
                | 121
                | 124
                | 186
                | 200
                | 202
                | 218
                | 230
                | 231
                | 234
        ) {
            return None;
        }
        let mut scheduler = self
            .task_scheduler
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Some(match syscall {
            14 => {
                use crate::os::procedure::SimProcedure;
                syscall::SysRtSigprocmask.run(emu)
            }
            15 => {
                use crate::os::procedure::SimProcedure;
                syscall::SysRtSigreturn.run(emu)
            }
            24 => scheduler.sched_yield(emu),
            35 => {
                use crate::os::procedure::SimProcedure;
                process_io::SysNanosleep
                    .run(emu)
                    .and_then(|_| scheduler.yield_to_next(emu))
            }
            230 => {
                use crate::os::procedure::SimProcedure;
                process_io::SysClockNanosleep
                    .run(emu)
                    .and_then(|_| scheduler.yield_to_next(emu))
            }
            39 => scheduler.getpid(emu),
            56 => scheduler.clone_thread(emu),
            60 => scheduler.exit_thread(emu),
            62 => scheduler.kill(emu),
            110 => scheduler.getppid(emu),
            111 => scheduler.getpgrp(emu),
            121 => scheduler.getpgid(emu),
            124 => scheduler.getsid(emu),
            186 => scheduler.gettid(emu),
            200 => scheduler.tkill(emu),
            202 => scheduler.futex(emu),
            218 => scheduler.set_tid_address(emu),
            231 => scheduler.exit_group(emu),
            234 => scheduler.tgkill(emu),
            _ => unreachable!("task syscall was filtered above"),
        })
    }
}

impl Default for LinuxEnv {
    fn default() -> Self {
        Self::new()
    }
}

/// Decode a Linux syscall return register as a positive `errno` when it lies
/// in `[-4095, -1]`. Handles 32-bit sign extension so `i386` and `ARM32` `-errno`
/// values are never mistaken for large positive return values.
pub(crate) fn decode_linux_syscall_errno(ret: u64, pointer_size: u8) -> Option<i64> {
    let signed = if pointer_size == 4 {
        i64::from(ret as u32 as i32)
    } else {
        ret as i64
    };
    if (-4095..=-1).contains(&signed) {
        Some(-signed)
    } else {
        None
    }
}

/// What a real kernel answers a syscall it does not have.
///
/// Answering zero instead is answering *success*, and a program that asked for
/// something and was told it worked proceeds on the strength of that. glibc's
/// start-up asks for `rseq` and `set_robust_list`, both of which are optional
/// and both of which it handles being refused; told they succeeded, it goes on
/// to use state the kernel never set up. `-ENOSYS` is not a worse answer than
/// silence, it is the only honest one, and it is the answer every caller of an
/// optional syscall is already written for.
const ENOSYS: u64 = (-38i64) as u64;

impl OsEnvironment for LinuxEnv {
    fn delivers_fault_signals(&self) -> bool {
        true
    }

    fn magic_range(&self) -> (u64, u64) {
        *self.magic_range.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn capture_concolic_state(
        &self,
    ) -> Result<Option<std::sync::Arc<dyn std::any::Any + Send + Sync>>> {
        if self
            .plt_lazy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
        {
            anyhow::bail!(
                "concolic state snapshot does not support active Linux lazy PLT binding state"
            );
        }
        let snapshot = self
            .task_scheduler
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .capture_concolic_snapshot()?;
        Ok(Some(std::sync::Arc::new(snapshot)))
    }

    fn concolic_state_bytes(&self, snapshot: &(dyn std::any::Any + Send + Sync)) -> usize {
        snapshot
            .downcast_ref::<task::LinuxTaskScheduler>()
            .map_or(0, task::LinuxTaskScheduler::approx_bytes)
    }

    fn describe_concolic_state(&self, snapshot: &(dyn std::any::Any + Send + Sync)) -> String {
        match snapshot.downcast_ref::<task::LinuxTaskScheduler>() {
            Some(scheduler) => format!("{scheduler:?}"),
            None => "mismatched snapshot type".to_string(),
        }
    }

    fn restore_concolic_state(
        &self,
        snapshot: Option<&(dyn std::any::Any + Send + Sync)>,
    ) -> Result<()> {
        if self
            .plt_lazy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
        {
            anyhow::bail!(
                "concolic state restore does not support active Linux lazy PLT binding state"
            );
        }
        let Some(any) = snapshot else {
            anyhow::bail!("missing LinuxEnv concolic task scheduler snapshot during restore");
        };
        let Some(saved) = any.downcast_ref::<task::LinuxTaskScheduler>() else {
            anyhow::bail!("mismatched OS concolic snapshot type for LinuxEnv");
        };
        self.task_scheduler
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .restore_concolic_snapshot(saved)
    }

    fn patch_imports(&self, state: &mut MachineState, binary: &LoadedBinary) -> Result<()> {
        let is_64bit = binary.inner().is_64bit;
        let range = if is_64bit {
            MAGIC_RANGE_64
        } else {
            MAGIC_RANGE_32
        };
        *self.magic_range.lock().unwrap_or_else(|e| e.into_inner()) = range;
        // Loader uses "ELF64" / "ELF32" / "ELF".
        if !binary.format.starts_with("ELF") {
            return Ok(());
        }
        // When a real interpreter is mapped, leave GOT for ld.so to fill.
        if dynlink::should_skip_got_hle(binary) {
            tracing::info!("dynlink: skipping GOT HLE patch (interpreter path active)");
            return Ok(());
        }

        let load_bias = image_info::elf_load_bias(binary.inner(), state.pie_placement);
        let ptr_size = if is_64bit { 8 } else { 4 };
        let magic_base = if is_64bit { MAGIC_BASE } else { MAGIC_BASE_32 };

        let mut plt_entries: Vec<_> = binary.inner().iat_symbols.iter().collect();
        plt_entries.sort_by_key(|&(&addr, _)| addr);

        if dynlink::lazy_bind_enabled() && !plt_entries.is_empty() {
            // Lazy PLT: install markers; first call binds via resolve_stub path.
            let mut table = dynlink::PltLazyTable {
                entries: Vec::new(),
                globals: std::collections::HashMap::new(),
                is_64bit,
            };
            for (i, (addr, name)) in plt_entries.iter().enumerate() {
                let addr = (**addr).wrapping_add(load_bias);
                let bare = name
                    .split('@')
                    .next()
                    .unwrap_or(name)
                    .split('!')
                    .next_back()
                    .unwrap_or(name)
                    .to_string();
                table.entries.push((addr, bare));
                let mark = dynlink::make_lazy_mark_for_arch(i, is_64bit);
                tracing::debug!(
                    "PLT lazy patch: {} @ 0x{:X} → mark 0x{:X}",
                    name,
                    addr,
                    mark
                );
                let mark_bytes =
                    crate::pcode::state::encode_u64(mark, ptr_size, state.spaces_layout.big_endian);
                state.write_ram_unwatched(addr, &mark_bytes[..ptr_size])?;
            }
            self.set_plt_lazy(table);
            return Ok(());
        }

        for (i, (&addr, name)) in plt_entries.into_iter().enumerate() {
            let addr = addr.wrapping_add(load_bias);
            // Preserve mini-dynlink BIND_NOW / SharedLibs resolutions: if the GOT
            // already holds a non-magic guest VA, leave it alone.
            if let Ok(cur) = state.read_space(state.ram_space(), addr, ptr_size) {
                if cur.len() == ptr_size {
                    let val = crate::pcode::state::decode_u64(&cur, state.spaces_layout.big_endian);
                    if dynlink::is_bound_got_slot(state, binary, val) {
                        tracing::debug!(
                            "PLT/GOT keep resolved: {} @ 0x{:X} → 0x{:X}",
                            name,
                            addr,
                            val
                        );
                        continue;
                    }
                }
            }
            let trampoline = magic_base + (i as u64 * 8);
            tracing::debug!(
                "PLT/GOT patch: {} @ 0x{:X} → trampoline 0x{:X}",
                name,
                addr,
                trampoline
            );
            let tramp_bytes = crate::pcode::state::encode_u64(
                trampoline,
                ptr_size,
                state.spaces_layout.big_endian,
            );
            state.write_ram_unwatched(addr, &tramp_bytes[..ptr_size])?;
        }
        Ok(())
    }

    fn resolve_stub(&self, binary: &LoadedBinary, magic_addr: u64) -> Option<String> {
        if magic_addr == POST_MAIN_EXIT_STUB || magic_addr == POST_MAIN_EXIT_STUB_32 {
            return Some("__fission_post_main_exit".into());
        }
        // Lazy PLT marker: synthetic name consumed by dispatch_hle.
        if let Some(idx) = dynlink::lazy_mark_index(magic_addr) {
            return Some(format!("__plt_lazy_{idx}"));
        }
        if magic_addr == dynlink::PLT_RESOLVER_STUB || magic_addr == dynlink::PLT_RESOLVER_STUB_32 {
            return Some("__plt_resolver".into());
        }
        let is_64bit = binary.inner().is_64bit;
        let (base, span) = if is_64bit {
            (MAGIC_BASE, 0x1000_0000u64)
        } else {
            (MAGIC_BASE_32, MAGIC_SPAN)
        };
        if magic_addr < base || magic_addr >= base + span {
            return None;
        }
        let index = ((magic_addr - base) / 8) as usize;
        let mut plt_entries: Vec<_> = binary.inner().iat_symbols.iter().collect();
        plt_entries.sort_by_key(|&(&addr, _)| addr);
        plt_entries
            .into_iter()
            .nth(index)
            .map(|(_, name)| name.split('@').next().unwrap_or(name).to_string())
    }

    fn dispatch_hle(&self, emu: &mut Emulator, func_name: &str) -> Result<HleResult> {
        // Lazy PLT: bind GOT slot then jump to resolved target (no return).
        if let Some(idx_str) = func_name.strip_prefix("__plt_lazy_") {
            if let Ok(idx) = idx_str.parse::<usize>() {
                let table = self.plt_lazy.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(ref tbl) = *table {
                    let extra = emu
                        .image_info
                        .as_ref()
                        .map(|i| i.dynlink.global_symbols.clone())
                        .unwrap_or_default();
                    let is_64bit = tbl.is_64bit;
                    let magic_base = if is_64bit { MAGIC_BASE } else { MAGIC_BASE_32 };
                    if let Some(target) = tbl.bind_slot(&mut emu.state, idx, magic_base, &extra) {
                        let is_magic = if is_64bit {
                            target >= MAGIC_BASE
                        } else {
                            (MAGIC_BASE_32..MAGIC_BASE_32 + MAGIC_SPAN).contains(&target)
                        };
                        // If target is still in HLE magic range, dispatch that name instead.
                        if is_magic && dynlink::lazy_mark_index(target).is_none() {
                            drop(table);
                            let name = self
                                .resolve_stub(&emu.binary, target)
                                .unwrap_or_else(|| format!("Unknown@0x{target:X}"));
                            return self.dispatch_hle(emu, &name);
                        }
                        return Ok(HleResult::JumpTo(target));
                    }
                }
                tracing::warn!("plt lazy: missing table/slot {idx}");
                return Ok(HleResult::Halt(127));
            }
        }
        if func_name == "__plt_resolver" {
            // Classic resolver entry without index — treat as halt diagnostic.
            tracing::warn!("plt resolver stub hit without slot index");
            return Ok(HleResult::Halt(127));
        }

        if func_name == "syscall" {
            // The registry is keyed on x86-64's numbering, and an architecture
            // using the generic table translates into it. A number with no
            // counterpart stays raw and is reported unknown -- see
            // `syscall_conv` for why inventing one would be worse.
            let Some(abi) = syscall_conv::SyscallAbi::try_for_arch(&emu.arch) else {
                let arch_name = emu.arch.name;
                tracing::warn!("No Linux syscall ABI registered for `{arch_name}`");
                emu.metrics
                    .note_hle_miss(&format!("syscall_abi:{arch_name}"));
                return Ok(HleResult::Unimplemented(format!(
                    "Linux syscall ABI for `{arch_name}`"
                )));
            };
            let raw_num = emu.raw_syscall_number();
            emu.metrics.note_guest_syscall(raw_num);
            let canonical = abi.canonical_number(raw_num);
            let guest_abi = abi.abi_name();
            let task_id = emu.current_tid;
            let args = emu.syscall_args();
            let pc = if emu.current_instruction_pc() != 0 {
                emu.current_instruction_pc()
            } else {
                emu.pc
            };
            let spec = syscall_abi::spec_for_abi(&abi, raw_num);
            let event_id = if !emu.observers.is_empty() {
                let id = emu.next_behavior_event_id();
                let detail = spec
                    .map(|spec| decode_syscall_args(emu, spec, &args))
                    .unwrap_or_default();
                let attempt = crate::observe::SyscallAttempt {
                    event_id: id,
                    task_id,
                    pc,
                    guest_abi,
                    raw_number: raw_num,
                    canonical_number: canonical,
                    name: spec.map(|s| s.name),
                    args,
                    detail,
                };
                emu.notify_syscall_attempt(&attempt);
                id
            } else {
                0
            };

            let sys_num = match canonical {
                Some(n) => n,
                None => {
                    tracing::warn!("Unimplemented Linux syscall: {} (raw)", raw_num);
                    emu.metrics.note_unknown_syscall(raw_num);
                    emu.set_syscall_return(ENOSYS)?;
                    if event_id != 0 {
                        let outcome = crate::observe::CallOutcome::unsupported(
                            Some(ENOSYS),
                            Some(38),
                            format!("unmapped {guest_abi} syscall {raw_num}"),
                        );
                        emu.notify_syscall_complete(event_id, task_id, &outcome);
                    }
                    return Ok(HleResult::Continue);
                }
            };
            emu.metrics.note_syscall(sys_num);
            // Sink: a syscall argument carrying data derived from an
            // untrusted source. Checked before the call, because the call is
            // what the tainted value is about to be used for.
            if matches!(emu.shadow_mode(), crate::observe::ShadowMode::Taint) {
                check_syscall_taint(emu, sys_num);
            }
            if let Some((register, second)) = abi.second_result(raw_num) {
                self.answer_second_result(emu, abi.result, register, second)?;
            }
            let (result, implemented) = if let Some(res) =
                self.dispatch_guest_task_syscall(emu, sys_num)
            {
                if res.is_ok() && matches!(emu.shadow_mode(), crate::observe::ShadowMode::Taint) {
                    taint_syscall_output(emu, sys_num);
                }
                (res, true)
            } else if let Some(proc) = self.simos.syscalls.get(&sys_num) {
                let res = proc.run(emu);
                // Source: a syscall that fills a guest buffer from outside.
                if res.is_ok() && matches!(emu.shadow_mode(), crate::observe::ShadowMode::Taint) {
                    taint_syscall_output(emu, sys_num);
                }
                (res, true)
            } else {
                tracing::warn!("Unimplemented Linux syscall: {}", sys_num);
                emu.metrics.note_unknown_syscall(sys_num);
                emu.set_syscall_return(ENOSYS)?;
                (Ok(HleResult::Continue), false)
            };

            if event_id != 0 {
                match &result {
                    Err(err) => {
                        let outcome = crate::observe::CallOutcome::error(
                            None,
                            None,
                            Some(format!("syscall handler error: {err}")),
                        );
                        emu.notify_syscall_complete(event_id, task_id, &outcome);
                    }
                    Ok(_) if !implemented => {
                        let outcome = crate::observe::CallOutcome::unsupported(
                            Some(ENOSYS),
                            Some(38),
                            format!("unimplemented Linux canonical syscall {sys_num}"),
                        );
                        emu.notify_syscall_complete(event_id, task_id, &outcome);
                    }
                    Ok(HleResult::Halt(code)) => {
                        let outcome = crate::observe::CallOutcome::halted(*code);
                        emu.notify_syscall_complete(event_id, task_id, &outcome);
                    }
                    Ok(HleResult::Deadlock) => {
                        let outcome = crate::observe::CallOutcome::deadlocked(Some(
                            "guest deadlock during syscall".into(),
                        ));
                        emu.notify_syscall_complete(event_id, task_id, &outcome);
                    }
                    Ok(HleResult::Schedule) => match spec.map(|spec| spec.name) {
                        // sched_yield completes immediately from the caller's
                        // viewpoint. Matched by name so the mapping does not
                        // duplicate the canonical numbering.
                        Some("sched_yield") => {
                            let outcome = crate::observe::CallOutcome::succeeded_guest(Some(0));
                            emu.notify_syscall_complete(event_id, task_id, &outcome);
                        }
                        // Thread exit: the caller never resumes, so there is no
                        // return value to report.
                        Some("exit" | "exit_group") => {
                            let code = (args[0] as u32) & 0xff;
                            let outcome = crate::observe::CallOutcome::halted(code);
                            emu.notify_syscall_complete(event_id, task_id, &outcome);
                        }
                        _ if emu.current_tid == task_id => {
                            let ret = emu.read_register_u64(abi.result).ok();
                            let outcome = match emu.read_syscall_errno() {
                                Some(errno) => {
                                    crate::observe::CallOutcome::error(ret, Some(errno), None)
                                }
                                None => crate::observe::CallOutcome::resumed_guest(ret),
                            };
                            emu.notify_syscall_complete(event_id, task_id, &outcome);
                        }
                        _ => {
                            let outcome = crate::observe::CallOutcome::blocked(Some(
                                "guest task blocked waiting in scheduler".into(),
                            ));
                            emu.notify_syscall_complete(event_id, task_id, &outcome);
                            emu.track_blocked_syscall(task_id, event_id);
                        }
                    },
                    Ok(HleResult::Continue | HleResult::JumpTo(_)) => {
                        let ret = emu.read_register_u64(abi.result).ok();
                        let outcome = match emu.read_syscall_errno() {
                            Some(38) => crate::observe::CallOutcome::unsupported(
                                ret,
                                Some(38),
                                "syscall returned ENOSYS".into(),
                            ),
                            Some(errno) => {
                                crate::observe::CallOutcome::error(ret, Some(errno), None)
                            }
                            None => crate::observe::CallOutcome::succeeded_guest(ret),
                        };
                        emu.notify_syscall_complete(event_id, task_id, &outcome);
                    }
                    Ok(HleResult::Unimplemented(name)) => {
                        let outcome = crate::observe::CallOutcome::unsupported(
                            None,
                            None,
                            format!("no handler for `{name}`"),
                        );
                        emu.notify_syscall_complete(event_id, task_id, &outcome);
                    }
                }
            }

            return result;
        }

        // After main returns into our synthetic stub: exit code is in the ABI return register.
        if func_name == "__fission_post_main_exit" {
            let Some(abi) = syscall_conv::SyscallAbi::try_for_arch(&emu.arch) else {
                return Ok(HleResult::Unimplemented(format!(
                    "Linux return ABI for `{}`",
                    emu.arch.name
                )));
            };
            let code = emu.read_register_u64(abi.result).unwrap_or(0) as u32;
            tracing::info!("post-main exit stub: code={}", code);
            return Ok(HleResult::Halt(code));
        }

        if let Some(proc) = self.simos.procedures.get(func_name) {
            proc.run(emu)
        } else if emu.strict_hle() {
            Ok(HleResult::Unimplemented(func_name.to_string()))
        } else {
            tracing::warn!(
                "Unimplemented libc function or procedure: {}. Returning 0.",
                func_name
            );
            emu.metrics.note_hle_miss(func_name);
            emu.write_return_val(0)?;
            Ok(HleResult::Continue)
        }
    }

    fn dispatch_userop(
        &self,
        emu: &mut Emulator,
        userop_name: &str,
        inputs: &[u64],
        _output_size: u32,
    ) -> Result<HleResult> {
        match userop_name {
            // Ghidra x86: `segment(FS, off)` / named `segment_fs` → linear address.
            "segment_fs" => {
                let offset = inputs.last().copied().unwrap_or(0);
                emu.callother_result = emu.fs_base.wrapping_add(offset);
                tracing::debug!(
                    "Linux HLE: segment_fs base=0x{:X} off=0x{:X} -> 0x{:X}",
                    emu.fs_base,
                    offset,
                    emu.callother_result
                );
            }
            "segment_gs" => {
                let offset = inputs.last().copied().unwrap_or(0);
                emu.callother_result = emu.gs_base.wrapping_add(offset);
            }
            "segment" => {
                // inputs: [seg_id_or_base, offset] — if first looks like FS selector
                // (0x63 / common) or we only have offset, use fs_base.
                let (base, offset) = match inputs.len() {
                    0 => (emu.fs_base, 0),
                    1 => (emu.fs_base, inputs[0]),
                    _ => {
                        let a = inputs[0];
                        let b = inputs[1];
                        // Heuristic: small first arg is selector → use FS/GS base.
                        if a <= 0x100 { (emu.fs_base, b) } else { (a, b) }
                    }
                };
                emu.callother_result = base.wrapping_add(offset);
                tracing::debug!(
                    "Linux HLE: segment base=0x{:X} off=0x{:X} -> 0x{:X}",
                    base,
                    offset,
                    emu.callother_result
                );
            }
            // `syscall` and `sysenter` are the entry, not the service: the
            // dispatcher below reads the number out of the registers, so
            // there is nothing for a userop to answer. `rdtsc` and `cpuid`
            // used to be named here too, which shadowed the processor
            // handler and left the guest reading a stale result slot.
            "syscall" | "sysenter" => {
                tracing::info!("Linux HLE: Instruct userop '{}' called", userop_name);
            }
            // `int 0x80`: i386 Linux's system call gate. The instruction
            // lifts to `target = swi(0x80); call [target]`, so the userop's
            // *value* is where execution goes next. Nothing answered it, the
            // value read as zero, and a 32-bit guest's first system call was
            // a jump to address 0 -- no i386 guest could make one at all.
            // Serve the call, then resume at the instruction after it.
            "swi" if inputs.first() == Some(&0x80) && emu.arch.name.starts_with("x86:LE:32") => {
                let result = self.dispatch_hle(emu, "syscall")?;
                emu.callother_result = emu.current_instruction_fallthrough();
                return Ok(result);
            }
            // Processor semantics rather than OS services: barriers,
            // exclusive access, hints. The same answer under every
            // environment, so it is written once.
            _ if crate::os::env::answer_processor_userop(emu, userop_name, inputs) => {}
            _ => {
                tracing::debug!(
                    "Linux HLE: Unhandled USEROP: {} (inputs: {:?})",
                    userop_name,
                    inputs
                );
                emu.note_unanswered_userop(userop_name);
            }
        }
        Ok(HleResult::Continue)
    }
}

/// Read a syscall's arguments the way its ABI says to, at the moment it is
/// made.
///
/// Bounded on purpose: a string argument is capped and a buffer preview is
/// capped, because the guest chooses these lengths and a report should not be
/// something the guest can make arbitrarily large. An unreadable pointer
/// degrades to `Ptr` rather than failing the call -- the syscall itself is
/// still about to run, and the report is not allowed to change that.
fn decode_syscall_args(
    emu: &mut Emulator,
    spec: &'static syscall_abi::SyscallSpec,
    args: &[u64; 6],
) -> Vec<crate::observe::SyscallArg> {
    use crate::observe::SyscallArg;
    use syscall_abi::ArgKind;

    /// Longest string a report will quote.
    const STR_CAP: usize = 256;
    /// Longest buffer prefix a report will quote.
    const BUF_CAP: usize = 64;

    let mut out = Vec::with_capacity(spec.args.len());
    for (i, kind) in spec.args.iter().enumerate() {
        let raw = args.get(i).copied().unwrap_or(0);
        out.push(match kind {
            ArgKind::Unused => continue,
            ArgKind::Int => SyscallArg::Int(raw as i64),
            ArgKind::Hex => SyscallArg::Hex(raw),
            ArgKind::Fd => SyscallArg::Fd(raw as i64),
            ArgKind::Ptr => SyscallArg::Ptr(raw),
            ArgKind::Flags(set) => SyscallArg::Flags {
                raw,
                decoded: syscall_abi::decode_flags(*set, raw),
            },
            ArgKind::Str => {
                if raw == 0 {
                    SyscallArg::Ptr(0)
                } else {
                    match libc::read_string(emu, raw) {
                        Ok(text) => {
                            let truncated = text.len() > STR_CAP;
                            SyscallArg::Str {
                                ptr: raw,
                                text: text.chars().take(STR_CAP).collect(),
                                truncated,
                            }
                        }
                        Err(_) => SyscallArg::Ptr(raw),
                    }
                }
            }
            ArgKind::Buf(len_index) => {
                let len = args.get(*len_index).copied().unwrap_or(0);
                let want = (len as usize).min(BUF_CAP);
                let ram = emu.state.ram_space();
                let preview = if raw == 0 || want == 0 {
                    Vec::new()
                } else {
                    emu.state
                        .read_space_readonly(ram, raw, want)
                        .unwrap_or_default()
                };
                SyscallArg::Buf {
                    ptr: raw,
                    len,
                    preview,
                }
            }
        });
    }
    out
}

/// Report a syscall argument that carries tainted data.
///
/// Two different findings, and the second is the common one:
///
/// - a tainted *value* in an argument register -- an fd, a length, or worse an
///   address computed from untrusted input;
/// - a tainted *buffer* an argument points at, which is what `write(fd, buf,
///   n)` looks like when `buf` holds something the run read from outside.
///   The pointer itself is clean there; only what it points at is not, so
///   checking registers alone misses the canonical case entirely.
fn check_syscall_taint(emu: &mut Emulator, number: u64) {
    use syscall_abi::ArgKind;

    let spec = syscall_abi::spec(number);
    let name = spec
        .map(|s| s.name.to_string())
        .unwrap_or_else(|| format!("syscall_{number}"));
    let pc = emu.current_instruction_pc();

    // The registers this guest passes syscall arguments in. They were
    // x86-64's by name, which on any other architecture do not exist: every
    // argument read as zero, so nothing was ever reported.
    let Some(abi) = syscall_conv::SyscallAbi::try_for_arch(&emu.arch) else {
        return;
    };
    let regs = abi.args;
    let args = emu.syscall_args();

    // Only the registers that carry arguments: a stack-passed argument has no
    // register to ask about.
    for (index, reg) in regs.iter().take(abi.register_arg_count()).enumerate() {
        if let Some(set) = emu.register_taint(reg) {
            let detail = format!("{name} arg{index}");
            emu.taint.hit(pc, "syscall arg", detail.clone(), set);
            emu.taint.hit_control(pc, "syscall arg", detail, set);
        }
    }

    let Some(spec) = spec else { return };
    let ram = emu.state.ram_space();
    for (index, kind) in spec.args.iter().enumerate() {
        // How far to look. A string's length is not known until it is read, so
        // scan a bounded window; a buffer says how long it is.
        let (addr, span) = match kind {
            ArgKind::Str => (args[index], 256u64),
            ArgKind::Buf(len_index) => (
                args[index],
                args.get(*len_index).copied().unwrap_or(0).min(4096),
            ),
            _ => continue,
        };
        if addr == 0 || span == 0 {
            continue;
        }
        // First tainted byte is enough: the finding is that the buffer carries
        // untrusted data, not how much of it does.
        if let Some(set) = (0..span).find_map(|i| emu.state.get_shadow_memory(ram, addr + i)) {
            let detail = format!("{name} arg{index} at 0x{addr:X}");
            emu.taint.hit(pc, "syscall buffer", detail.clone(), set);
            emu.taint.hit_control(pc, "syscall buffer", detail, set);
        }
    }
}

/// Mark what a syscall just read in from outside the guest.
///
/// After the call, not before: the buffer holds the data only once the call
/// has run, and the length that matters is what it actually returned, not what
/// was asked for.
fn taint_syscall_output(emu: &mut Emulator, number: u64) {
    // (buffer argument index, length: from the return value or an argument).
    // `number` is the canonical one, so these are right for every guest; the
    // registers are looked up by the guest's ABI, not named.
    let (buf_arg, len_from_ret) = match number {
        // read(fd, buf, count) / recvfrom(fd, buf, len, ...) -> bytes read
        0 | 45 => (1, true),
        // getrandom(buf, buflen, flags) -> bytes written
        318 => (0, true),
        _ => return,
    };
    // A call that failed read nothing in, whatever its result register holds:
    // under a flag-and-positive-errno ABI an `EBADF` looks like a byte count.
    if emu.read_syscall_errno().is_some() {
        return;
    }
    let Some(abi) = syscall_conv::SyscallAbi::try_for_arch(&emu.arch) else {
        return;
    };
    let Ok(addr) = emu.read_register_u64(abi.args[buf_arg]) else {
        return;
    };
    if addr == 0 {
        return;
    }
    let len = if len_from_ret {
        // Sign-extended from the register's own width: a 32-bit guest's -1
        // is not four billion bytes.
        let width = u32::from(emu.arch.pointer_size).min(8) * 8;
        let raw = emu.read_register_u64(abi.result).unwrap_or(0);
        let ret = ((raw << (64 - width)) as i64) >> (64 - width);
        if ret <= 0 {
            return;
        }
        ret as u64
    } else {
        return;
    };
    let label = syscall_abi::spec(number)
        .map(|s| s.name.to_string())
        .unwrap_or_else(|| format!("syscall_{number}"));
    emu.taint_range(addr, len.min(1 << 20), label);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcode::page_map::prot;
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder};

    /// A Linux snapshot's fingerprint carries the scheduler's content, so two
    /// machines with different process identities do not compare equal.
    #[test]
    fn a_linux_snapshot_fingerprints_the_scheduler() {
        let env = LinuxEnv::new();
        let first = env.capture_concolic_state().unwrap().unwrap();
        *env.task_scheduler.lock().unwrap() =
            task::LinuxTaskScheduler::with_process_identity(task::GuestProcessIdentity {
                pid: 4242,
                ppid: 1,
                pgid: 4242,
                sid: 4242,
            });
        let second = env.capture_concolic_state().unwrap().unwrap();
        assert_ne!(
            env.describe_concolic_state(&*first),
            env.describe_concolic_state(&*second)
        );
        assert!(env.concolic_state_bytes(&*first) > 0);
    }

    #[test]
    fn patch_imports_32bit_does_not_clobber_adjacent_slot() {
        let env = LinuxEnv::new();
        let mut state = MachineState::new();

        let got_slot1 = 0x2000u64;
        let got_slot2 = 0x2004u64;
        state.page_map.map_region(0x2000, 0x1000, prot::RW, true);

        // Fill slot 2 with a sentinel value
        state
            .write_ram_unwatched(got_slot2, &[0xDE, 0xAD, 0xBE, 0xEF])
            .unwrap();

        let binary = LoadedBinaryBuilder::new("test_32".into(), DataBuffer::Heap(vec![0; 0x1000]))
            .format("ELF32")
            .is_64bit(false)
            .add_iat_symbol(got_slot1, "printf".into())
            .build()
            .unwrap();

        env.patch_imports(&mut state, &binary).unwrap();

        // Slot 1 should have received a 4-byte magic address
        let slot1_bytes = state.read_space(state.ram_space(), got_slot1, 4).unwrap();
        let slot1_val = u32::from_le_bytes(slot1_bytes.try_into().unwrap());
        assert_eq!(slot1_val as u64, MAGIC_BASE_32);

        // Slot 2 must remain completely intact
        let slot2_bytes = state.read_space(state.ram_space(), got_slot2, 4).unwrap();
        assert_eq!(slot2_bytes, vec![0xDE, 0xAD, 0xBE, 0xEF]);
    }

    #[test]
    fn resolve_stub_32bit_and_64bit() {
        let env = LinuxEnv::new();

        let bin_32 = LoadedBinaryBuilder::new("test_32".into(), DataBuffer::Heap(vec![0; 0x1000]))
            .format("ELF32")
            .is_64bit(false)
            .add_iat_symbol(0x2000, "printf".into())
            .add_iat_symbol(0x2004, "malloc".into())
            .build()
            .unwrap();

        assert_eq!(
            env.resolve_stub(&bin_32, MAGIC_BASE_32),
            Some("printf".into())
        );
        assert_eq!(
            env.resolve_stub(&bin_32, MAGIC_BASE_32 + 8),
            Some("malloc".into())
        );
        assert_eq!(
            env.resolve_stub(&bin_32, POST_MAIN_EXIT_STUB_32),
            Some("__fission_post_main_exit".into())
        );
        assert_eq!(
            env.resolve_stub(&bin_32, dynlink::PLT_RESOLVER_STUB_32),
            Some("__plt_resolver".into())
        );

        let bin_64 = LoadedBinaryBuilder::new("test_64".into(), DataBuffer::Heap(vec![0; 0x1000]))
            .format("ELF64")
            .is_64bit(true)
            .add_iat_symbol(0x4000, "puts".into())
            .build()
            .unwrap();

        assert_eq!(env.resolve_stub(&bin_64, MAGIC_BASE), Some("puts".into()));
        assert_eq!(
            env.resolve_stub(&bin_64, POST_MAIN_EXIT_STUB),
            Some("__fission_post_main_exit".into())
        );
        assert_eq!(
            env.resolve_stub(&bin_64, dynlink::PLT_RESOLVER_STUB),
            Some("__plt_resolver".into())
        );
    }

    #[test]
    fn elf64_import_slot_31_does_not_collide_with_post_main_exit_stub() {
        let env = LinuxEnv::new();
        let mut builder =
            LoadedBinaryBuilder::new("many_imports".into(), DataBuffer::Heap(vec![0; 0x1000]))
                .format("ELF64")
                .is_64bit(true);
        for i in 0..40u64 {
            builder = builder.add_iat_symbol(0x4000 + i * 8, format!("imp_{i}"));
        }
        let bin = builder.build().unwrap();
        assert_eq!(
            env.resolve_stub(&bin, MAGIC_BASE + 31 * 8),
            Some("imp_31".into())
        );
        assert_eq!(
            env.resolve_stub(&bin, POST_MAIN_EXIT_STUB),
            Some("__fission_post_main_exit".into())
        );
        assert_eq!(dynlink::lazy_mark_index(POST_MAIN_EXIT_STUB), None);
        assert_eq!(dynlink::lazy_mark_index(POST_MAIN_EXIT_STUB_32), None);
    }
}
