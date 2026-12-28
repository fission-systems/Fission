//! Facade for signature resources resolved via [`fission_core::resources::ResourceProvider`].

use crate::api_types::{ApiSignature, ApiTypeDatabase, ApiTypeError};
use crate::import_flat::symbol_for_win_api_database_lookup;
use fission_core::core::ghidra_no_return;
use serde::Serialize;
use std::sync::{LazyLock, OnceLock};

pub static SIGNATURE_RESOURCES: LazyLock<SignatureResourceProvider> =
    LazyLock::new(SignatureResourceProvider::detect);

#[derive(Debug)]
pub struct SignatureResourceProvider {
    api_types: OnceLock<Result<ApiTypeDatabase, ApiTypeError>>,
    api_types_32: OnceLock<Result<ApiTypeDatabase, ApiTypeError>>,
}

impl SignatureResourceProvider {
    pub fn detect() -> Self {
        Self {
            api_types: OnceLock::new(),
            api_types_32: OnceLock::new(),
        }
    }

    fn db_for_bitness(&self, is_64bit: bool) -> &Result<ApiTypeDatabase, ApiTypeError> {
        if is_64bit {
            self.api_types
                .get_or_init(|| ApiTypeDatabase::from_utils_signatures_for_bitness(true))
        } else {
            self.api_types_32
                .get_or_init(|| ApiTypeDatabase::from_utils_signatures_for_bitness(false))
        }
    }

    pub fn api_signatures(&self) -> Result<impl Iterator<Item = &ApiSignature>, &ApiTypeError> {
        self.db_for_bitness(true)
            .as_ref()
            .map(ApiTypeDatabase::iter)
    }

    pub fn api_signature(&'static self, name: &str) -> Option<&'static ApiSignature> {
        self.api_signature_for_bitness(name, true)
    }

    pub fn api_signature_for_bitness(
        &'static self,
        name: &str,
        is_64bit: bool,
    ) -> Option<&'static ApiSignature> {
        let db = self.db_for_bitness(is_64bit).as_ref().ok()?;
        db.get(name)
    }

    /// The process-wide catalog for one bitness, or `None` if it failed to load.
    ///
    /// Callers that only need lookups share this instance (and its decompressed
    /// blocks) instead of building their own `ApiTypeDatabase`.
    pub fn api_database_for_bitness(&self, is_64bit: bool) -> Option<&ApiTypeDatabase> {
        self.db_for_bitness(is_64bit).as_ref().ok()
    }

    pub fn api_signatures_json(&self) -> Option<String> {
        let signatures: Vec<&ApiSignature> = self.api_signatures().ok()?.collect();
        serde_json::to_string(&signatures).ok()
    }
}

/// Whether a call of `name` leaves nothing for its caller to read.
///
/// Two independent sources, either of which is decisive:
///
/// 1. The API type library's signature says the return type is `void`.
/// 2. Ghidra's no-return lists name it. A function that never returns cannot
///    have left a result behind either, and that covers the ones missing from
///    the signature library (`__stack_chk_fail`, `setutent`). Asked across
///    every executable format rather than the binary's own, which callers do
///    not carry: the names on those lists are libc/OS primitives whose
///    no-return-ness does not vary by container.
///
/// The builder's repair and normalize's receiver cleanup both ask this, so
/// that neither takes a value from a receiver the other drops.
pub fn callee_leaves_no_result(name: &str) -> bool {
    let returns_void = |name: &str| {
        SIGNATURE_RESOURCES
            .api_signature(name)
            .map(|signature| matches!(signature.return_type.trim(), "void" | "VOID"))
    };
    let declared = returns_void(name)
        .or_else(|| symbol_for_win_api_database_lookup(name).and_then(returns_void));
    if declared == Some(true) {
        return true;
    }
    let index = ghidra_no_return::ghidra_no_return_index();
    [
        ghidra_no_return::GHIDRA_FORMAT_ELF,
        ghidra_no_return::GHIDRA_FORMAT_PE,
        ghidra_no_return::GHIDRA_FORMAT_MACHO,
    ]
    .iter()
    .any(|format| index.is_no_return(format, None, None, name))
}

impl Serialize for SignatureResourceProvider {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let api_signature_count = self
            .db_for_bitness(true)
            .as_ref()
            .map_or(0, ApiTypeDatabase::len);
        serializer.serialize_u64(api_signature_count as u64)
    }
}
