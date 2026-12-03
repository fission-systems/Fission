//! Disassembly and p-code translation interfaces, from
//! `decompiler/cpp/translate.{hh,cc}`.
//!
//! [`Translate`] extends [`RegisterLookup`] and exposes [`TranslateBase`]
//! configuration. Engines own an [`AddrSpaceManager`]; register lookup is
//! installed separately so base-level decode paths can resolve named registers.
//!
//! Address-space management and join records live in `kuna-base` and are
//! re-exported here. [`varnode_data_from_storage`] and
//! [`storage_from_varnode_data`] convert between base-level [`VarnodeStorage`]
//! and numeric p-code varnodes.
//!
//! [`PcodeEmit`] receives decoded operations; [`AssemblyEmit`] receives assembly
//! text. [`register_translate_ids`] registers the translation marshal identifiers,
//! including the identifiers shared with `kuna-base` and `kuna-num`.


use crate::base::marshal::{AttributeId, ElementId, IdRegistry};
use crate::num::float::FloatFormat;
use crate::num::pcoderaw::{VarnodeData};

// Names from translate.hh whose port lives in kuna-base (see module docs);
// re-exported so the C++ header maps onto this module.
pub use crate::base::space::VarnodeStorage;

// Marshal ids from translate.cc.  Those needed by kuna-base/kuna-num decode
// paths are defined (and documented) there; the rest are defined here.
pub use crate::base::space::{
    ATTRIB_CONTAIN, ATTRIB_DEFAULTSPACE, ELEM_SPACES, ELEM_SPACE_BASE, ELEM_SPACE_OTHER,
    ELEM_SPACE_OVERLAY, ELEM_SPACE_UNIQUE,
};
pub use crate::num::pcoderaw::{ATTRIB_CODE, ELEM_SPACEID};

/// Marshaling attribute "uniqbase"
pub const ATTRIB_UNIQBASE: AttributeId = AttributeId::new("uniqbase", 46);

/// Marshaling element \<op>
pub const ELEM_OP: ElementId = ElementId::new("op", 27);
/// Marshaling element \<sleigh>
pub const ELEM_SLEIGH: ElementId = ElementId::new("sleigh", 28);
/// Marshaling element \<space>
pub const ELEM_SPACE: ElementId = ElementId::new("space", 29);
/// Marshaling element \<truncate_space>
pub const ELEM_TRUNCATE_SPACE: ElementId = ElementId::new("truncate_space", 36);

/// Register every translate.cc AttributeId/ElementId on the given registry
/// (the explicit stand-in for the C++ static-object registration; follow-up
/// to `IdRegistry::with_base_ids`, which covers only the kuna-base tables).
pub fn register_translate_ids(registry: &mut IdRegistry) {
    registry.register_attribute(&ATTRIB_CODE);
    registry.register_attribute(&ATTRIB_CONTAIN);
    registry.register_attribute(&ATTRIB_DEFAULTSPACE);
    registry.register_attribute(&ATTRIB_UNIQBASE);
    registry.register_element(&ELEM_OP);
    registry.register_element(&ELEM_SLEIGH);
    registry.register_element(&ELEM_SPACE);
    registry.register_element(&ELEM_SPACEID);
    registry.register_element(&ELEM_SPACES);
    registry.register_element(&ELEM_SPACE_BASE);
    registry.register_element(&ELEM_SPACE_OTHER);
    registry.register_element(&ELEM_SPACE_OVERLAY);
    registry.register_element(&ELEM_SPACE_UNIQUE);
    registry.register_element(&ELEM_TRUNCATE_SPACE);
}


/// Convert a kuna-num `VarnodeData` into the kuna-base storage triple.
pub fn storage_from_varnode_data(vd: &VarnodeData) -> VarnodeStorage {
    VarnodeStorage { space: vd.space.clone(), offset: vd.offset, size: vd.size }
}









/// The concrete data members of the C++ abstract class `Translate`
/// (`target_isbigendian`, `unique_base`, `alignment`, `floatformats`) plus
/// their non-virtual methods.  An engine implementing [`Translate`] embeds
/// one and exposes it through [`Translate::translate_base`].
#[derive(Debug)]
pub struct TranslateBase {
    /// \b true if the general endianness of the process is big endian
    target_isbigendian: bool,
    /// Starting offset into unique space
    unique_base: u32,
    /// Byte modulo on which instructions are aligned (C++ protected; same
    /// crate access for the engine)
    pub(crate) alignment: i32,
    /// Floating point formats utilized by the processor (C++ protected)
    pub(crate) floatformats: Vec<FloatFormat>,
}

impl TranslateBase {
    /// Constructor for the translator (C++ `Translate::Translate`).
    ///
    /// This constructs only a shell for the Translate object.  It won't be
    /// usable until it is initialized for a specific processor.  The main
    /// entry point for this is the `Translate::initialize` method.
    pub fn new() -> Self {
        TranslateBase {
            target_isbigendian: false,
            unique_base: 0,
            alignment: 1,
            floatformats: Vec::new(),
        }
    }

    /// Set general endianness to \b big if val is \b true (C++ protected
    /// `setBigEndian`).
    ///
    /// Although endianness is usually specified on the space, most languages
    /// set an endianness across the entire processor.
    pub fn set_big_endian(&mut self, val: bool) {
        self.target_isbigendian = val;
    }

    /// Set the base offset for new temporary registers (C++ protected
    /// `setUniqueBase`).
    ///
    /// This routine sets the boundary of the portion of the \e unique space
    /// allocated for the pcode engine, and sets the base offset where
    /// registers created by the simplification process can start being
    /// allocated.
    pub fn set_unique_base(&mut self, val: u32) {
        if val > self.unique_base {
            self.unique_base = val;
        }
    }


    /// Is the processor big endian?
    pub fn is_big_endian(&self) -> bool {
        self.target_isbigendian
    }




    /// Get the base offset for new temporary registers.
    ///
    /// Return the first offset within the \e unique space after the range
    /// statically reserved by Translate.  This is generally the starting
    /// offset where dynamic temporary registers can start to be allocated.
    pub fn get_unique_base(&self) -> u32 {
        self.unique_base
    }

}

impl Default for TranslateBase {
    fn default() -> Self {
        Self::new()
    }
}


