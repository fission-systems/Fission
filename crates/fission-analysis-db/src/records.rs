//! Canonical table row records and the address-interval index.

use super::*;
use fission_loader::LoadedBinary;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryMetadata {
    pub content_hash: String,
    pub format: String,
    pub bitness: u8,
    pub image_base: u64,
    pub entry_point: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endian: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub abi: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub language_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compiler_spec_id: Option<String>,
    /// Packed-binary fact for the analysed image (loader `packers` module).
    /// Boxed: rare and comparatively large, and `BinaryMetadata` is held
    /// inline in snapshot deltas.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packing: Option<Box<PackingFact>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackingVerdict {
    NotPacked,
    Suspected,
    Packed,
}

/// The packed input this image was statically unpacked from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnpackedFrom {
    pub packer: String,
    pub method: String,
    pub packed_hash: String,
    pub packed_size: u64,
}

/// Loader fact: whether the analysed bytes are packed, by what, and whether
/// they are themselves an image derived by unpacking. Owned by
/// `fission_loader::loader::packers`; this is its canonical, typed copy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackingFact {
    pub verdict: PackingVerdict,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Fission can rebuild the original statically (no execution).
    pub static_unpack_supported: bool,
    /// Signal kinds that fired, in a stable order (`stub_signature`, ...).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signals: Vec<String>,
    /// Set when the analysed image was derived from a packed input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unpacked_from: Option<UnpackedFrom>,
    pub provenance: Provenance,
}

impl PackingFact {
    /// `None` when the loader recorded neither a packing report nor an
    /// unpack origin (e.g. a binary built by hand in a test).
    #[must_use]
    pub fn from_loaded_binary(binary: &LoadedBinary) -> Option<Self> {
        use fission_loader::loader::packers as lp;
        if binary.packing.is_none() && binary.unpacked_from.is_none() {
            return None;
        }
        let report = binary.packing.as_ref();
        let verdict = match report.map(|r| r.verdict) {
            Some(lp::PackingVerdict::Packed) => PackingVerdict::Packed,
            Some(lp::PackingVerdict::Suspected) => PackingVerdict::Suspected,
            _ => PackingVerdict::NotPacked,
        };
        let packer = report.and_then(|r| r.packer.as_ref());
        let mut signals: Vec<String> = report
            .map(|r| {
                r.signals
                    .iter()
                    .map(|s| {
                        match s.kind {
                            lp::PackingSignalKind::PackerSectionName => "packer_section_name",
                            lp::PackingSignalKind::WritableExecutableSection => {
                                "writable_executable_section"
                            }
                            lp::PackingSignalKind::HighEntropySection => "high_entropy_section",
                            lp::PackingSignalKind::EntryOutsideCodeSection => {
                                "entry_outside_code_section"
                            }
                            lp::PackingSignalKind::TinyImportTable => "tiny_import_table",
                            lp::PackingSignalKind::StubSignature => "stub_signature",
                        }
                        .to_string()
                    })
                    .collect()
            })
            .unwrap_or_default();
        signals.dedup();
        let (confidence, detail) = match verdict {
            PackingVerdict::Packed => (FactConfidence::Proven, "validated packer header"),
            PackingVerdict::Suspected => (FactConfidence::Low, "two or more weak signals"),
            PackingVerdict::NotPacked => (FactConfidence::Medium, "no packer header found"),
        };
        Some(Self {
            verdict,
            packer: packer.map(|p| p.name.clone()),
            method: packer.and_then(|p| p.method.clone()),
            static_unpack_supported: packer
                .is_some_and(|p| p.unpack_support == lp::UnpackSupport::Static),
            signals,
            unpacked_from: binary.unpacked_from.as_ref().map(|u| UnpackedFrom {
                packer: u.packer.clone(),
                method: u.method.clone(),
                packed_hash: u.packed_hash.clone(),
                packed_size: u.packed_size,
            }),
            provenance: Provenance {
                source: FactSource::Loader,
                confidence,
                detail: Some(detail.to_string()),
            },
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Permissions {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryBlock {
    pub id: MemoryBlockId,
    pub name: String,
    pub start: u64,
    /// Bytes present in the mapped address space.
    pub size: u64,
    /// Format-declared in-memory size before initialized data expansion.
    pub virtual_size: u64,
    pub file_offset: u64,
    pub file_size: u64,
    pub permissions: Permissions,
    pub provenance: Provenance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FunctionKind {
    Code,
    Import,
    ImportThunk,
    Export,
    DebugSymbol,
    Thunk,
    Discovered,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionRecord {
    pub id: FunctionId,
    pub name: String,
    pub entry: u64,
    pub size: u64,
    pub kind: FunctionKind,
    pub is_import: bool,
    pub is_export: bool,
    pub is_thunk: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thunk_target: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_block: Option<MemoryBlockId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_library: Option<String>,
    pub provenance: Provenance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolKind {
    Import,
    Export,
    Function,
    Label,
    Data,
    RelocationTarget,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolRecord {
    pub id: SymbolId,
    pub name: String,
    pub address: u64,
    pub kind: SymbolKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub provenance: Provenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelocationRecord {
    pub id: RelocationId,
    pub address: u64,
    pub relocation_type: u32,
    pub size: u8,
    pub addend: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<SymbolId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol_name: Option<String>,
    pub provenance: Provenance,
}

/// One constant-pool entry that an instruction of a bytecode binary (Java
/// class file, DEX) refers to, as the loader read it. The entry is named in
/// the file's own spelling (`java/io/PrintStream`, `(Ljava/lang/String;)V`).
///
/// The key is `(space, token)`: a class file has one pool, a DEX has one
/// table per kind of item, so a token alone does not identify an entry. The
/// table is built once from loader facts and is not edited by deltas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConstantPoolRecord {
    pub id: ConstantPoolId,
    pub space: fission_loader::loader::PoolSpace,
    pub token: u32,
    pub kind: fission_loader::loader::PoolKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descriptor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<fission_loader::loader::PoolConstant>,
    pub provenance: Provenance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AddressInterval {
    start: u64,
    end: u64,
    index: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct AddressIntervalIndex {
    intervals: Vec<AddressInterval>,
    prefix_max_end: Vec<u64>,
}

impl AddressIntervalIndex {
    pub(super) fn from_items<T>(
        items: &[T],
        mut range: impl FnMut(&T) -> Option<(u64, u64)>,
    ) -> Self {
        let mut intervals = Vec::with_capacity(items.len());
        let mut sorted = true;
        let mut prev_key: Option<(u64, u64, usize)> = None;
        for (index, item) in items.iter().enumerate() {
            let Some((start, end)) = range(item) else {
                continue;
            };
            if start >= end {
                continue;
            }
            let key = (start, end, index);
            if let Some(prev) = prev_key
                && key < prev
            {
                sorted = false;
            }
            prev_key = Some(key);
            intervals.push(AddressInterval { start, end, index });
        }
        if !sorted {
            intervals
                .sort_unstable_by_key(|interval| (interval.start, interval.end, interval.index));
        }

        let mut prefix_max_end = Vec::with_capacity(intervals.len());
        let mut max_end = 0;
        for interval in &intervals {
            max_end = max_end.max(interval.end);
            prefix_max_end.push(max_end);
        }

        Self {
            intervals,
            prefix_max_end,
        }
    }

    pub(super) fn find_best(
        &self,
        address: u64,
        mut is_better: impl FnMut(usize, Option<usize>) -> bool,
    ) -> Option<usize> {
        let mut cursor = self
            .intervals
            .partition_point(|interval| interval.start <= address);
        let mut best = None;

        while cursor > 0 {
            if self.prefix_max_end[cursor - 1] <= address {
                break;
            }
            cursor -= 1;
            let interval = self.intervals[cursor];
            if address < interval.end && is_better(interval.index, best) {
                best = Some(interval.index);
            }
        }

        best
    }

    pub(super) fn any_containing(
        &self,
        address: u64,
        mut predicate: impl FnMut(usize) -> bool,
    ) -> bool {
        let mut cursor = self
            .intervals
            .partition_point(|interval| interval.start <= address);

        while cursor > 0 {
            if self.prefix_max_end[cursor - 1] <= address {
                break;
            }
            cursor -= 1;
            let interval = self.intervals[cursor];
            if address < interval.end && predicate(interval.index) {
                return true;
            }
        }

        false
    }

    /// Count intervals containing `address`. Binary-searches to the last
    /// interval starting at or before `address`, then walks backwards until
    /// the prefix-max end proves nothing earlier can contain it. This is
    /// O(log N + k) only when few earlier intervals are scanned; with
    /// deeply nested intervals the backward walk can visit O(N) entries.
    pub(super) fn count_containing(&self, address: u64) -> usize {
        let mut cursor = self
            .intervals
            .partition_point(|interval| interval.start <= address);
        let mut count = 0usize;

        while cursor > 0 {
            if self.prefix_max_end[cursor - 1] <= address {
                break;
            }
            cursor -= 1;
            if address < self.intervals[cursor].end {
                count += 1;
            }
        }

        count
    }
}
