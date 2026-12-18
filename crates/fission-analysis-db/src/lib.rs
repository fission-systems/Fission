//! Typed, immutable program metadata shared by Fission analysis layers.
//!
//! `fission-loader` owns format parsing. This crate converts those raw facts
//! into a deterministic snapshot with canonical table IDs and explicit
//! provenance. It intentionally contains no binary parser or NIR pass.
//!
//! # Row identity
//!
//! A row ID (`FunctionId`, `MemoryBlockId`, `SymbolId`, `RelocationId`,
//! `ConstantPoolId`) in a
//! published [`ProgramSnapshot`] is that row's canonical table index, and it is
//! scoped to that one snapshot: publishing a replacement renumbers rows, so an
//! ID must not be carried from one snapshot into another. Facts that need to
//! survive republication are keyed by the row's natural key (entry, address,
//! name), not by its ID.
//!
//! Inside a [`ProgramSnapshotBuilder`] rows carry *staging* IDs. A builder
//! never issues the same staging ID twice, not even after the row holding it
//! is removed, so a foreign key left pointing at a removed row stays dangling
//! and is reported at publication instead of binding to a row added later.
//! [`ProgramSnapshotBuilder::canonicalize`] ends the staging scope: it maps
//! every staging ID to its canonical index and turns references that name no
//! unique staged row into dangling references.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

mod builder;
mod identity;
mod integrity;
mod invalidation;
mod loader_facts;
mod quarantine;
mod records;
mod snapshot;
#[cfg(test)]
mod tests;
pub use builder::*;
pub use identity::*;
pub use integrity::{
    FactInventory, SnapshotIntegrityIssue, SnapshotIntegrityReport, SnapshotTable,
};
pub use invalidation::{
    AbstainReason, AddressResolution, AddressSpan, DeltaFootprint, DerivedResolutionComputation,
    DerivedResolutionOutcome, IncompleteReason, InvalidationMetrics, InvalidationPolicy,
    IsolationLevel, NaturalFactKey, ObservedQueryOutcome, PinnedReadView, PredicateScope,
    PublishDerivedOutcome, QueryCompleteness, QueryDependencyToken, QueryShape,
    RevisionedAddressResolver, SnapshotRevisionStamp, TableGenerations,
};
use loader_facts::*;
pub use quarantine::{QuarantinedPublication, RejectedRow, RowRejection};
pub use records::*;
pub use snapshot::*;

pub const PROGRAM_SNAPSHOT_SCHEMA: &str = "fission-program-snapshot-v1";

macro_rules! typed_id {
    ($name:ident) => {
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
        )]
        #[serde(transparent)]
        pub struct $name(pub u32);
    };
}

typed_id!(MemoryBlockId);
typed_id!(FunctionId);
typed_id!(SymbolId);
typed_id!(RelocationId);
typed_id!(ConstantPoolId);
