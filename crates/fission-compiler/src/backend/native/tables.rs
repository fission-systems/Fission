//! The generated tables, checked in. `the_tables_are_what_generation_produces`
//! (`template_gates.rs`) writes them.

pub(super) mod aarch64 {
    include!("tables/aarch64.rs");
}

pub(super) mod riscv64 {
    include!("tables/riscv64.rs");
}
