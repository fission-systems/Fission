//! Regenerating the packed resources under `crates/fission-resources/data/`
//! from their source inputs (ADR 0022 step 4). One module per script family.

pub mod enum_groups;
pub mod exports;
pub mod gdt;
pub mod golang;
pub mod ordinals;
pub mod phnt;
pub mod py_json;
pub mod struct_layout;
pub mod struct_merge;
pub mod structures;
pub mod text_pack;
pub mod wdk;
