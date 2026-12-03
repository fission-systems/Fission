//! Address-based decoding context and tracked register values.
//!
//! [`ContextDatabase`] defines the interface; [`ContextInternal`] stores context
//! in address partitions, and [`ContextCache`] caches the current flow range.
//! Context values use `u32` words. Variable names are byte strings ordered
//! lexicographically by byte.
//!
//! Region updates call back for each context blob in database order. Explicit
//! assignments mark change points; a flowing update stops where the affected
//! bits are already marked. Cloning `FreeArray` copies values and clears masks,
//! so a split inherits values without marking another explicit assignment.
//!
//! The cache receives its database as a method parameter and fetches values
//! even on a range hit. Reads therefore observe direct database changes,
//! including new split points inside the cached range; unlike the upstream
//! cached pointer, no old context blob is retained.


use crate::base::marshal::{ElementId, IdRegistry};

// ---------------------------------------------------------------------------
// Marshaling ids (globalcontext.cc; numeric values pinned by the packed
// wire format)
// ---------------------------------------------------------------------------

/// Marshaling element \<context_data>
pub const ELEM_CONTEXT_DATA: ElementId = ElementId::new("context_data", 120);
/// Marshaling element \<context_points>
pub const ELEM_CONTEXT_POINTS: ElementId = ElementId::new("context_points", 121);
/// Marshaling element \<context_pointset>
pub const ELEM_CONTEXT_POINTSET: ElementId = ElementId::new("context_pointset", 122);
/// Marshaling element \<context_set>
pub const ELEM_CONTEXT_SET: ElementId = ElementId::new("context_set", 123);
/// Marshaling element \<set>
pub const ELEM_SET: ElementId = ElementId::new("set", 124);
/// Marshaling element \<tracked_pointset>
pub const ELEM_TRACKED_POINTSET: ElementId = ElementId::new("tracked_pointset", 125);
/// Marshaling element \<tracked_set>
pub const ELEM_TRACKED_SET: ElementId = ElementId::new("tracked_set", 126);

/// The element ids defined by `globalcontext.cc` (in C++ these register
/// themselves via global constructors; see `crate::base::marshal::IdRegistry`).
pub static GLOBALCONTEXT_ELEMENT_IDS: &[&ElementId] = &[
    &ELEM_CONTEXT_DATA,
    &ELEM_CONTEXT_POINTS,
    &ELEM_CONTEXT_POINTSET,
    &ELEM_CONTEXT_SET,
    &ELEM_SET,
    &ELEM_TRACKED_POINTSET,
    &ELEM_TRACKED_SET,
];

/// Register every globalcontext element id with the given registry
/// (the explicit replacement for the C++ global-constructor registration).
pub fn register_globalcontext_ids(registry: &mut IdRegistry) {
    for e in GLOBALCONTEXT_ELEMENT_IDS {
        registry.register_element(e);
    }
}

// ---------------------------------------------------------------------------
// ContextBitRange
// ---------------------------------------------------------------------------



// ---------------------------------------------------------------------------
// TrackedContext / TrackedSet
// ---------------------------------------------------------------------------






// ---------------------------------------------------------------------------
// ContextDatabase
// ---------------------------------------------------------------------------



// ---------------------------------------------------------------------------
// ContextInternal
// ---------------------------------------------------------------------------








// ---------------------------------------------------------------------------
// ContextCache
// ---------------------------------------------------------------------------




