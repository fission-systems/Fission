//! Malformed-input tests: a damaged ELF, Mach-O, PE or TE image must be
//! refused or loaded, never panicked on, hung on, or over-allocated for.
//!
//! A binary of its own, apart from `tests/integration/`: `mutation.rs`
//! installs a counting global allocator and a panic hook for the process.

mod mutation;

mod aout_malformed_headers;
mod avr_malformed_headers;
mod bios_malformed_headers;
mod cgc_malformed_headers;
mod dol_malformed_headers;
mod elf_malformed_headers;
mod ftab_malformed_headers;
mod gb_malformed_headers;
mod gba_malformed_headers;
mod gns1_malformed_headers;
mod macho_malformed_headers;
mod mbn_malformed_headers;
mod mclf_malformed_headers;
mod mdt_malformed_headers;
mod mz_malformed_headers;
mod nes_malformed_headers;
mod nro_malformed_headers;
mod nso_malformed_headers;
mod pe_te_malformed_headers;
mod pebble_malformed_headers;
mod psxexe_malformed_headers;
