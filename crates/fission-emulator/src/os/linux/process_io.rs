//! Readiness, descriptor-flag, sleeping and process-query syscalls.
//!
//! A language runtime makes these before `main`: Rust's std `poll`s the three
//! standard descriptors, Go's reads their flags with `fcntl`, and aborts on
//! `ENOSYS`.
//!
//! There is one guest process and nothing outside it can make a descriptor
//! ready later, so a descriptor is ready when it is open, and a wait with
//! nothing to wait for only moves the guest clock.

use anyhow::Result;

use crate::core::Emulator;
use crate::os::env::HleResult;
use crate::os::procedure::SimProcedure;
use crate::os::vfs::VfsOpenAccess;

const EBADF: i64 = 9;
const EFAULT: i64 = 14;
const EINVAL: i64 = 22;
const ENOSYS: i64 = 38;

const POLLIN: u16 = 0x1;
const POLLOUT: u16 = 0x4;
const POLLNVAL: u16 = 0x20;

/// The most descriptors one `poll`/`select` may name (the default
/// `RLIMIT_NOFILE`).
const MAX_FDS: u64 = 1024;

fn answer(emu: &mut Emulator, value: i64) -> Result<HleResult> {
    emu.set_syscall_return(value as u64)?;
    Ok(HleResult::Continue)
}

fn read_bytes(emu: &mut Emulator, addr: u64, len: usize) -> Option<Vec<u8>> {
    let ram = emu.state.ram_space();
    emu.state.read_space(ram, addr, len).ok()
}

fn write_bytes(emu: &mut Emulator, addr: u64, data: &[u8]) -> bool {
    let ram = emu.state.ram_space();
    emu.state.write_space(ram, addr, data).is_ok()
}

fn read_word(emu: &mut Emulator, addr: u64) -> Option<u64> {
    let width = usize::from(emu.arch.pointer_size);
    let bytes = read_bytes(emu, addr, width)?;
    Some(super::guest_load(emu, &bytes))
}

/// What can be done with `fd` now: `None` when it is not open. The standard
/// descriptors are VFS files too.
fn readiness(emu: &Emulator, fd: u64) -> Option<u16> {
    emu.vfs.files.get(&fd).map(|file| match file.access {
        VfsOpenAccess::ReadOnly => POLLIN,
        VfsOpenAccess::WriteOnly => POLLOUT,
        VfsOpenAccess::ReadWrite => POLLIN | POLLOUT,
    })
}

/// Move the guest clock by the `timespec` at `addr`. A null pointer moves
/// nothing.
fn sleep_for_timespec(emu: &mut Emulator, addr: u64) -> std::result::Result<(), i64> {
    if addr == 0 {
        return Ok(());
    }
    let width = u64::from(emu.arch.pointer_size);
    let sec = read_word(emu, addr).ok_or(EFAULT)?;
    let nsec = read_word(emu, addr + width).ok_or(EFAULT)?;
    if (sec as i64) < 0 || nsec >= 1_000_000_000 {
        return Err(EINVAL);
    }
    emu.slept_ns = emu
        .slept_ns
        .saturating_add(sec.saturating_mul(1_000_000_000))
        .saturating_add(nsec);
    Ok(())
}

/// `poll` and `ppoll`, which differ only in how the timeout is given.
fn poll(emu: &mut Emulator, fds: u64, count: u64) -> std::result::Result<i64, i64> {
    if count > MAX_FDS {
        return Err(EINVAL);
    }
    let mut ready = 0;
    for index in 0..count {
        // struct pollfd { int fd; short events; short revents; }
        let entry = fds.wrapping_add(index * 8);
        let bytes = read_bytes(emu, entry, 8).ok_or(EFAULT)?;
        let fd = super::guest_load(emu, &bytes[0..4]) as u32 as i32;
        let events = super::guest_load(emu, &bytes[4..6]) as u16;
        let revents = match u64::try_from(fd) {
            Err(_) => 0,
            Ok(fd) => readiness(emu, fd).map_or(POLLNVAL, |ready| ready & events),
        };
        let out = super::guest_bytes(emu, u64::from(revents), 2);
        if !write_bytes(emu, entry + 6, &out) {
            return Err(EFAULT);
        }
        ready += i64::from(revents != 0);
    }
    Ok(ready)
}

pub struct SysPoll;
impl SimProcedure for SysPoll {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let (fds, count) = (emu.syscall_arg(0), emu.syscall_arg(1));
        let timeout_ms = emu.syscall_arg(2) as u32 as i32;
        let result = poll(emu, fds, count);
        if result == Ok(0) && timeout_ms > 0 {
            emu.slept_ns = emu.slept_ns.saturating_add(timeout_ms as u64 * 1_000_000);
        }
        answer(emu, result.unwrap_or_else(|errno| -errno))
    }
}

pub struct SysPpoll;
impl SimProcedure for SysPpoll {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let (fds, count) = (emu.syscall_arg(0), emu.syscall_arg(1));
        let timeout = emu.syscall_arg(2);
        let result = poll(emu, fds, count).and_then(|ready| {
            if ready == 0 {
                sleep_for_timespec(emu, timeout)?;
            }
            Ok(ready)
        });
        answer(emu, result.unwrap_or_else(|errno| -errno))
    }
}

/// Clear from the three `fd_set`s what is not ready and count what is left.
fn select(emu: &mut Emulator, count: u64, sets: [u64; 3]) -> std::result::Result<i64, i64> {
    if count > MAX_FDS {
        return Err(EINVAL);
    }
    let width = u64::from(emu.arch.pointer_size);
    let bits = width * 8;
    let mut ready = 0;
    for (set, wanted) in sets.into_iter().zip([POLLIN, POLLOUT, 0]) {
        if set == 0 {
            continue;
        }
        for word_index in 0..count.div_ceil(bits) {
            let at = set.wrapping_add(word_index * width);
            let word = read_word(emu, at).ok_or(EFAULT)?;
            let mut kept = 0u64;
            for bit in 0..bits {
                let fd = word_index * bits + bit;
                if fd >= count || word & (1 << bit) == 0 {
                    continue;
                }
                if readiness(emu, fd).ok_or(EBADF)? & wanted != 0 {
                    kept |= 1 << bit;
                    ready += 1;
                }
            }
            let out = super::guest_word(emu, kept);
            if !write_bytes(emu, at, &out) {
                return Err(EFAULT);
            }
        }
    }
    Ok(ready)
}

fn select_sets(emu: &mut Emulator) -> (u64, [u64; 3]) {
    let count = emu.syscall_arg(0);
    let sets = [emu.syscall_arg(1), emu.syscall_arg(2), emu.syscall_arg(3)];
    (count, sets)
}

pub struct SysSelect;
impl SimProcedure for SysSelect {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let (count, sets) = select_sets(emu);
        let timeout = emu.syscall_arg(4);
        let result = select(emu, count, sets).and_then(|ready| {
            if ready == 0 && timeout != 0 {
                // struct timeval { long tv_sec; long tv_usec; }
                let width = u64::from(emu.arch.pointer_size);
                let sec = read_word(emu, timeout).ok_or(EFAULT)?;
                let usec = read_word(emu, timeout + width).ok_or(EFAULT)?;
                let ns = sec
                    .saturating_mul(1_000_000_000)
                    .saturating_add(usec.saturating_mul(1_000));
                emu.slept_ns = emu.slept_ns.saturating_add(ns);
            }
            Ok(ready)
        });
        answer(emu, result.unwrap_or_else(|errno| -errno))
    }
}

pub struct SysPselect6;
impl SimProcedure for SysPselect6 {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let (count, sets) = select_sets(emu);
        let timeout = emu.syscall_arg(4);
        let result = select(emu, count, sets).and_then(|ready| {
            if ready == 0 {
                sleep_for_timespec(emu, timeout)?;
            }
            Ok(ready)
        });
        answer(emu, result.unwrap_or_else(|errno| -errno))
    }
}

pub struct SysFcntl;
impl SimProcedure for SysFcntl {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        const F_GETFD: u64 = 1;
        const F_SETFD: u64 = 2;
        const F_GETFL: u64 = 3;
        const F_SETFL: u64 = 4;
        let fd = emu.syscall_arg(0);
        let command = emu.syscall_arg(1);
        let Some(ready) = readiness(emu, fd) else {
            return answer(emu, -EBADF);
        };
        let value = match command {
            F_GETFD | F_SETFD | F_SETFL => 0,
            // O_RDONLY, O_WRONLY or O_RDWR.
            F_GETFL => match (ready & POLLIN != 0, ready & POLLOUT != 0) {
                (true, true) => 2,
                (false, _) => 1,
                _ => 0,
            },
            _ => -EINVAL,
        };
        answer(emu, value)
    }
}

pub struct SysNanosleep;
impl SimProcedure for SysNanosleep {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let request = emu.syscall_arg(0);
        let result = if request == 0 {
            Err(EFAULT)
        } else {
            sleep_for_timespec(emu, request)
        };
        answer(emu, result.map_or_else(|errno| -errno, |()| 0))
    }
}

pub struct SysClockNanosleep;
impl SimProcedure for SysClockNanosleep {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        const TIMER_ABSTIME: u64 = 1;
        let flags = emu.syscall_arg(1);
        let request = emu.syscall_arg(2);
        let result = if request == 0 {
            Err(EFAULT)
        } else if flags & TIMER_ABSTIME != 0 {
            let width = u64::from(emu.arch.pointer_size);
            match (read_word(emu, request), read_word(emu, request + width)) {
                (Some(sec), Some(nsec)) => {
                    let until = sec
                        .saturating_sub(super::GUEST_EPOCH_SECONDS)
                        .saturating_mul(1_000_000_000)
                        .saturating_add(nsec);
                    emu.slept_ns = emu.slept_ns.max(until);
                    Ok(())
                }
                _ => Err(EFAULT),
            }
        } else {
            sleep_for_timespec(emu, request)
        };
        answer(emu, result.map_or_else(|errno| -errno, |()| 0))
    }
}

pub struct SysMadvise;
impl SimProcedure for SysMadvise {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        const MADV_DONTNEED: u64 = 4;
        let start = emu.syscall_arg(0);
        let len = emu.syscall_arg(1);
        let advice = emu.syscall_arg(2);
        let Some(end) = start.checked_add(len).filter(|_| start % 4096 == 0) else {
            return answer(emu, -EINVAL);
        };
        // Every other advice may be ignored. This one may not: anonymous pages
        // read as zero afterwards, and allocators rely on it.
        if advice == MADV_DONTNEED {
            let zeros = [0u8; 4096];
            for (from, to) in emu.state.page_map.anonymous_writable_ranges(start, end) {
                let mut at = from;
                while at < to {
                    let step = (to - at).min(zeros.len() as u64);
                    if !write_bytes(emu, at, &zeros[..step as usize]) {
                        return answer(emu, -EFAULT);
                    }
                    at += step;
                }
            }
        }
        answer(emu, 0)
    }
}

pub struct SysSchedGetaffinity;
impl SimProcedure for SysSchedGetaffinity {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let size = emu.syscall_arg(1);
        let mask = emu.syscall_arg(2);
        let width = u64::from(emu.arch.pointer_size);
        if size < width {
            return answer(emu, -EINVAL);
        }
        // One processor; the raw call returns the bytes it copied.
        let one = super::guest_word(emu, 1);
        if !write_bytes(emu, mask, &one) {
            return answer(emu, -EFAULT);
        }
        answer(emu, width as i64)
    }
}

pub struct SysSysinfo;
impl SimProcedure for SysSysinfo {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        // The 32-bit layouts differ and are not modelled.
        if emu.arch.pointer_size != 8 {
            return answer(emu, -ENOSYS);
        }
        let info = emu.syscall_arg(0);
        let mut blob = [0u8; 112];
        let uptime = super::guest_bytes(emu, 1 + emu.slept_ns / 1_000_000_000, 8);
        let ram = super::guest_bytes(emu, 1 << 30, 8);
        blob[0..8].copy_from_slice(&uptime);
        blob[32..40].copy_from_slice(&ram); // totalram
        blob[40..48].copy_from_slice(&ram); // freeram
        blob[80..82].copy_from_slice(&super::guest_bytes(emu, 1, 2)); // procs
        blob[104..108].copy_from_slice(&super::guest_bytes(emu, 1, 4)); // mem_unit
        if !write_bytes(emu, info, &blob) {
            return answer(emu, -EFAULT);
        }
        answer(emu, 0)
    }
}

pub struct SysSigaltstack;
impl SimProcedure for SysSigaltstack {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        const SS_DISABLE: u64 = 2;
        let old = emu.syscall_arg(1);
        // struct stack_t { void *ss_sp; int ss_flags; size_t ss_size; }. A new
        // stack is accepted and not used: handlers run on the current stack,
        // so the old one always reads as disabled.
        if old != 0 {
            let width = usize::from(emu.arch.pointer_size);
            let mut blob = vec![0u8; width * 3];
            let flags = super::guest_bytes(emu, SS_DISABLE, 4);
            blob[width..width + 4].copy_from_slice(&flags);
            if !write_bytes(emu, old, &blob) {
                return answer(emu, -EFAULT);
            }
        }
        answer(emu, 0)
    }
}
