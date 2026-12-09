//! ELF dynamic linker scaffolding (cleanroom; no QEMU/vendor deps).
//!
//! Dynamic binaries use one of these paths:
//! 1. **HLE GOT** (default): patch JUMP_SLOT/GLOB_DAT to magic trampolines and
//!    emulate libc entry (`__libc_start_main`) without loading `ld.so`.
//! 2. **Interpreter**: when `FISSION_ENABLE_DYNLINK=1` and the host can open the
//!    `PT_INTERP` path (or `FISSION_LD_SO` override), map the interpreter into
//!    guest memory and transfer entry to it. Full glibc/musl ld.so still needs
//!    richer openat/mmap/read coverage — this is the structural path, not a
//!    claim of complete dynamic linking.
//!
//! AArch64 currently uses the HLE GOT path only. It applies `RELATIVE`,
//! `ABS64`, `GLOB_DAT`, and `JUMP_SLOT` relocations from the ELF dynamic table;
//! imported calls are then routed through the registered HLE procedures.
//! AArch64 interpreters and guest shared libraries are not loaded yet. This
//! path never searches host library directories by soname.

mod closure;
mod elf_read;
mod elf_tables;
mod mapping;
mod options;
mod prepare;
mod reloc;
#[cfg(test)]
mod tests;

pub use self::closure::{build_plt_lazy_table, install_lazy_got};
pub use self::elf_read::parse_dt_needed;
pub use self::elf_tables::apply_rela_aarch64;
#[allow(unused_imports)]
pub(crate) use self::elf_tables::{Aarch64DynamicTables, Elf64DynamicTables};
pub use self::options::{
    DynlinkInfo, DynlinkMode, DynlinkOptions, LoadedLibIdentity, PLT_LAZY_MARK, PLT_LAZY_MARK_32,
    PLT_RESOLVER_STUB, PLT_RESOLVER_STUB_32, PltLazyTable, SymbolConflict, is_bound_got_slot,
    is_resolved_got_target, lazy_bind_enabled, lazy_mark_index, make_lazy_mark, make_lazy_mark_32,
    make_lazy_mark_for_arch, set_dynlink_options,
};
#[allow(unused_imports)]
pub(crate) use self::prepare::{dynlink_enabled, host_interp_candidate};
pub use self::prepare::{
    parse_pt_interp, prepare_dynlink, prepare_dynlink_with_search_paths, should_skip_got_hle,
};
pub use self::reloc::{ET_DYN, ET_EXEC, RelaApplyStats, apply_rela_x86_64};

#[cfg(test)]
use self::closure::lib_search_paths;
#[cfg(test)]
use self::options::DYNLINK_OPTIONS;
