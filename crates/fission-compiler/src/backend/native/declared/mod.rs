//! The instruction forms each backend may emit: how each is written and what
//! its operands may be. Their templates are generated from these lists.

/// An id for each form, and the forms in id order, from one list.
macro_rules! forms {
    ($id:ident, $list:ident { $($variant:ident: $mnemonic:literal, $syntax:literal, [$($domain:expr),*] $(, $aliases:expr)?;)* }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(in crate::backend::native) enum $id {
            $($variant,)*
        }

        pub(in crate::backend::native) const $list: &[Form] = &[$(
            Form {
                name: stringify!($variant),
                mnemonic: $mnemonic,
                syntax: $syntax,
                domains: &[$($domain),*],
                aliases: forms!(@aliases $($aliases)?),
            },
        )*];
    };
    (@aliases) => { &[] };
    (@aliases $aliases:expr) => { $aliases };
}

mod aarch64;
mod riscv64;

pub(super) use aarch64::{A64, A64_FORMS};
pub(super) use riscv64::{RV64_FORMS, Rv64};
