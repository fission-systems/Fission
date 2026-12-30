//! Direct OS kernel boot loaders (cleanroom, pure Rust).

pub mod linux_bzimage;
pub mod multiboot;

pub use linux_bzimage::{
    BzImageError, BzImageHeader, E820Entry, LinuxBootPlan, load_linux_bzimage,
};
pub use multiboot::{
    MULTIBOOT1_BOOTLOADER_MAGIC, MULTIBOOT1_HEADER_MAGIC, MultibootError, MultibootHeader,
    MultibootPlan, load_multiboot1,
};
