//! Files mapped `MAP_SHARED`.
//!
//! Guest RAM is one copy of each page, so a shared file mapping cannot alias
//! the file's bytes. It is modelled instead as a copy that is *authoritative*
//! for its range while it lives: whatever reads the file -- `read`, another
//! `mmap` -- first gets the mapping's bytes written back, and so does a
//! mapping on its way out (`munmap`, `MAP_FIXED` over it). That is exact for
//! one live mapping of a file. Two cases it cannot reproduce are refused
//! rather than run wrong:
//!
//! * two live shared mappings of one file at once (a store through one is
//!   not seen through the other): the second `mmap` is `EOPNOTSUPP`;
//! * writing the file through its descriptor while it is mapped (the
//!   mapping would not see it): the VFS answers `ETXTBSY`.
//!
//! A mapping outlives its descriptor's `close`, as on Linux; nothing can
//! read that file any more, so from then on it is plain memory. Whether the
//! descriptor allowed writing is kept, because it decides whether
//! `mprotect` may add `PROT_WRITE` (`EACCES` otherwise, as on Linux).
//!
//! UPX's ELF stubs decompress code into a writable shared mapping of a
//! `memfd` at its final address and then make it executable, which is why
//! this exists.

use crate::core::Emulator;

/// One live shared mapping of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedFileMap {
    pub base: u64,
    pub len: u64,
    /// The descriptor it was mapped from; `None` once that was closed.
    pub fd: Option<u64>,
    /// File offset of `base`.
    pub offset: u64,
    /// Whether the descriptor was open for writing.
    pub fd_writable: bool,
}

impl SharedFileMap {
    fn end(&self) -> u64 {
        self.base.saturating_add(self.len)
    }

    fn overlaps(&self, start: u64, end: u64) -> bool {
        self.base < end && start < self.end()
    }
}

/// Copy the bytes of every live mapping of `fd` back into its file.
pub(crate) fn write_back(emu: &mut Emulator, fd: u64) {
    if emu.shared_file_maps.is_empty() {
        return;
    }
    let ram = emu.state.ram_space();
    let maps: Vec<SharedFileMap> = emu
        .shared_file_maps
        .iter()
        .filter(|m| m.fd == Some(fd))
        .cloned()
        .collect();
    for map in maps {
        let Some(file) = emu.vfs.files.get(&fd) else {
            continue;
        };
        let size = file.content.len() as u64;
        let start = map.offset.min(size);
        let end = map.offset.saturating_add(map.len).min(size);
        if start >= end {
            continue;
        }
        let Ok(bytes) = emu
            .state
            .read_space_readonly(ram, map.base, (end - start) as usize)
        else {
            continue;
        };
        if let Some(file) = emu.vfs.files.get_mut(&fd) {
            file.content[start as usize..end as usize].copy_from_slice(&bytes);
        }
    }
}

/// Write back every live mapping that overlaps `[start, start + len)`, which
/// is about to be unmapped or mapped over.
pub(crate) fn write_back_range(emu: &mut Emulator, start: u64, len: u64) {
    let end = start.saturating_add(len);
    let fds: Vec<u64> = emu
        .shared_file_maps
        .iter()
        .filter(|m| m.overlaps(start, end))
        .filter_map(|m| m.fd)
        .collect();
    for fd in fds {
        write_back(emu, fd);
    }
}

/// Forget the parts of live mappings inside `[start, start + len)`, which no
/// longer map the file. The parts outside stay tracked.
pub(crate) fn forget_range(emu: &mut Emulator, start: u64, len: u64) {
    let end = start.saturating_add(len);
    if !emu.shared_file_maps.iter().any(|m| m.overlaps(start, end)) {
        return;
    }
    let mut kept = Vec::with_capacity(emu.shared_file_maps.len());
    for map in std::mem::take(&mut emu.shared_file_maps) {
        if !map.overlaps(start, end) {
            kept.push(map);
            continue;
        }
        if map.base < start {
            kept.push(SharedFileMap {
                len: start - map.base,
                ..map.clone()
            });
        }
        if map.end() > end {
            kept.push(SharedFileMap {
                base: end,
                len: map.end() - end,
                offset: map.offset + (end - map.base),
                ..map.clone()
            });
        }
    }
    emu.shared_file_maps = kept;
    refresh_pins(emu);
}

/// Whether mapping `fd` shared at `[start, start + len)` would alias a live
/// mapping of the same file that it does not replace.
pub(crate) fn would_alias(emu: &Emulator, fd: u64, start: u64, len: u64, replaces: bool) -> bool {
    let end = start.saturating_add(len);
    emu.shared_file_maps
        .iter()
        .filter(|m| m.fd == Some(fd))
        .any(|m| !(replaces && m.base >= start && m.end() <= end))
}

pub(crate) fn track(emu: &mut Emulator, map: SharedFileMap) {
    emu.shared_file_maps.push(map);
    refresh_pins(emu);
}

/// The descriptor was closed: its mappings stay, as plain memory.
pub(crate) fn orphan_fd(emu: &mut Emulator, fd: u64) {
    for map in &mut emu.shared_file_maps {
        if map.fd == Some(fd) {
            map.fd = None;
        }
    }
}

/// Whether `[start, start + len)` holds a shared mapping of a file whose
/// descriptor was not open for writing.
pub(crate) fn has_read_only_file(emu: &Emulator, start: u64, len: u64) -> bool {
    let end = start.saturating_add(len);
    emu.shared_file_maps
        .iter()
        .any(|m| !m.fd_writable && m.overlaps(start, end))
}

/// A descriptor with a live shared mapping refuses writes (see the module
/// documentation); one without does not.
fn refresh_pins(emu: &mut Emulator) {
    let mapped: std::collections::HashSet<u64> =
        emu.shared_file_maps.iter().filter_map(|m| m.fd).collect();
    for (fd, file) in emu.vfs.files.iter_mut() {
        file.shared_mapped = mapped.contains(fd);
    }
}
