//! Versioned, integrity-checked, and schema-validated emulator snapshots.
//!
//! Snapshots are treated as **untrusted bytes until validated**. Both the
//! versioned `FSSN` v1 envelope and the bounded legacy raw-bincode fallback
//! enforce allocation limits before decoding, reject truncated or trailing
//! bytes, and validate all memory/page/space/architecture invariants before any
//! live `Emulator` state is touched.
//!
//! # Integrity vs. authenticity
//!
//! The `FSSN` v1 header carries an unkeyed SHA-256 checksum over the serialized
//! payload to detect accidental corruption or partial writes. An unkeyed
//! checksum does **not** prove cryptographic authenticity against an attacker
//! who can craft both payload and checksum; validation guards memory safety and
//! structural invariants independently of the checksum.

use crate::arch::Endianness;
use crate::core::Emulator;
use crate::pcode::page_map::{PAGE_MASK, PAGE_SIZE, prot};
use crate::pcode::state::{HOST_REG_FILE_SIZE, MachineState, MemoryPage};
use anyhow::Result;
use bincode::Options;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::{BufWriter, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

/// Magic header identifying versioned Fission emulator snapshots.
pub const SNAPSHOT_MAGIC: &[u8; 4] = b"FSSN";

/// Current snapshot container version.
pub const SNAPSHOT_FORMAT_VERSION: u32 = 1;

/// Fixed size of the `FSSN` v1 binary header:
/// `magic(4) + version(4) + flags(4) + payload_len(8) + sha256(32)`.
pub const SNAPSHOT_HEADER_BYTES: usize = 52;

const ALLOWED_PROT_MASK: u8 =
    prot::READ | prot::WRITE | prot::EXEC | prot::VALID | prot::WRITE_ORG | prot::ANON;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Resource limits applied at snapshot deserialization and semantic validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotLimits {
    pub max_file_bytes: u64,
    /// Bound on the encoded payload bytes bincode will consume. This counts input
    /// bytes, not resident memory: a 1-byte `None` shadow entry expands to 8 bytes
    /// in memory, so `max_total_page_bytes` and the page limits are the memory bounds.
    pub max_decoded_bytes: u64,
    pub max_spaces: usize,
    pub max_pages_per_space: usize,
    pub max_total_pages: usize,
    pub max_total_page_bytes: usize,
    pub max_page_size: u64,
    pub max_mappings: usize,
    pub max_space_name_bytes: usize,
    pub allow_legacy_unversioned: bool,
}

impl Default for SnapshotLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: 256 * 1024 * 1024,
            max_decoded_bytes: 256 * 1024 * 1024,
            max_spaces: 64,
            max_pages_per_space: 65_536,
            max_total_pages: 65_536,
            max_total_page_bytes: 256 * 1024 * 1024,
            max_page_size: 64 * 1024,
            max_mappings: 65_536,
            max_space_name_bytes: 256,
            allow_legacy_unversioned: true,
        }
    }
}

/// Optional target-provenance metadata stored inside versioned `FSSN` snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotMetadata {
    pub arch_name: Option<String>,
    pub pointer_size: Option<u8>,
    pub endian: Option<String>,
    pub binary_hash: Option<String>,
}

/// Explicit failure reasons when loading, validating, or restoring a snapshot.
#[derive(Debug, thiserror::Error)]
pub enum SnapshotValidationError {
    #[error("snapshot I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("snapshot exceeds maximum allowed byte budget ({actual} > {limit})")]
    PayloadTooLarge { actual: u64, limit: u64 },
    #[error("snapshot envelope is truncated or shorter than declared length: {0}")]
    TruncatedEnvelope(String),
    #[error("unsupported snapshot format version {found} (supported: {SNAPSHOT_FORMAT_VERSION})")]
    UnsupportedVersion { found: u32 },
    #[error("unsupported snapshot header flags 0x{flags:08x}")]
    UnsupportedFlags { flags: u32 },
    #[error("snapshot payload integrity digest mismatch")]
    IntegrityMismatch,
    #[error("legacy unversioned snapshots are disabled by policy")]
    LegacyDisallowed,
    #[error("snapshot bincode decode failed: {0}")]
    DecodeFailed(String),
    #[error("invalid snapshot address space layout: {0}")]
    InvalidSpaceLayout(String),
    #[error("invalid snapshot address space {space:?}: {reason}")]
    InvalidAddressSpace { space: String, reason: String },
    #[error("invalid snapshot page at {space:?}+0x{page_addr:x}: {reason}")]
    InvalidPage {
        space: String,
        page_addr: u64,
        reason: String,
    },
    #[error("invalid snapshot page map: {0}")]
    InvalidPageMap(String),
    #[error("invalid host register file length {len} (max {HOST_REG_FILE_SIZE})")]
    InvalidHostRegFile { len: usize },
    #[error("snapshot validation resource budget exceeded: {0}")]
    BudgetExceeded(String),
    #[error("snapshot target architecture mismatch: {0}")]
    ArchitectureMismatch(String),
    #[error("snapshot binary hash mismatch (snapshot {expected:?}, target {actual:?})")]
    BinaryMismatch { expected: String, actual: String },
}

/// Wire payload for versioned `FSSN` v1 snapshots.
#[derive(Serialize, Deserialize)]
struct SnapshotEnvelopeV1 {
    state: MachineState,
    pc: u64,
    trigger_addr: u64,
    created_at: SystemTime,
    metadata: SnapshotMetadata,
}

/// Legacy raw bincode snapshot (fixed-width integer encoding) representation kept strictly bounded during decode.
#[derive(Deserialize)]
struct RawSnapshotV0 {
    state: MachineState,
    pc: u64,
    trigger_addr: u64,
    created_at: SystemTime,
}

/// A point-in-time snapshot of the emulator state.
#[derive(Serialize, Deserialize)]
pub struct EmulatorSnapshot {
    pub state: MachineState,
    pub pc: u64,
    pub trigger_addr: u64,
    pub created_at: SystemTime,
    #[serde(skip)]
    pub metadata: Option<SnapshotMetadata>,
}

fn endian_label(endian: Endianness) -> &'static str {
    match endian {
        Endianness::Little => "little",
        Endianness::Big => "big",
    }
}

fn guest_addr_limit(is_64bit: bool) -> u128 {
    if is_64bit { 1u128 << 64 } else { 1u128 << 32 }
}

impl EmulatorSnapshot {
    /// Captures the current state of the emulator along with architecture and binary identity metadata.
    pub fn capture(emu: &Emulator, trigger_addr: u64) -> Self {
        Self {
            state: emu.state.clone(),
            pc: emu.pc,
            trigger_addr,
            created_at: SystemTime::now(),
            metadata: Some(SnapshotMetadata {
                arch_name: Some(emu.arch.name.to_string()),
                pointer_size: Some(emu.arch.pointer_size),
                endian: Some(endian_label(emu.arch.endian).to_string()),
                binary_hash: Some(emu.binary.hash.clone()),
            }),
        }
    }

    /// Validates all structural, resource-budget, and memory-map invariants without mutating state.
    pub fn validate(
        &self,
        limits: &SnapshotLimits,
    ) -> std::result::Result<(), SnapshotValidationError> {
        if self.state.host_reg_file.len() > HOST_REG_FILE_SIZE {
            return Err(SnapshotValidationError::InvalidHostRegFile {
                len: self.state.host_reg_file.len(),
            });
        }

        let layout = &self.state.spaces_layout;
        let core_ids = [
            layout.const_space,
            layout.unique,
            layout.register,
            layout.ram,
        ];
        let mut unique_core = HashSet::with_capacity(4);
        for id in core_ids {
            if !unique_core.insert(id) {
                return Err(SnapshotValidationError::InvalidSpaceLayout(format!(
                    "duplicate core address-space id {id}"
                )));
            }
        }
        if layout.by_name.len() > limits.max_spaces {
            return Err(SnapshotValidationError::BudgetExceeded(format!(
                "spaces_layout.by_name has {} entries (max {})",
                layout.by_name.len(),
                limits.max_spaces
            )));
        }
        if self.state.spaces.len() > limits.max_spaces {
            return Err(SnapshotValidationError::BudgetExceeded(format!(
                "snapshot has {} address spaces (max {})",
                self.state.spaces.len(),
                limits.max_spaces
            )));
        }
        for required_id in [layout.unique, layout.register, layout.ram] {
            if !self.state.spaces.contains_key(&required_id) {
                return Err(SnapshotValidationError::InvalidSpaceLayout(format!(
                    "missing required address space id {required_id}"
                )));
            }
        }

        let mut total_pages: usize = 0;
        let mut total_page_bytes: usize = 0;
        for space in self.state.spaces.values() {
            if space.name.is_empty() || space.name.len() > limits.max_space_name_bytes {
                return Err(SnapshotValidationError::InvalidAddressSpace {
                    space: space.name.clone(),
                    reason: format!(
                        "name length {} outside 1..={}",
                        space.name.len(),
                        limits.max_space_name_bytes
                    ),
                });
            }
            if space.page_size == 0
                || !space.page_size.is_power_of_two()
                || space.page_size > limits.max_page_size
            {
                return Err(SnapshotValidationError::InvalidAddressSpace {
                    space: space.name.clone(),
                    reason: format!(
                        "invalid page_size {} (must be non-zero power of two <= {})",
                        space.page_size, limits.max_page_size
                    ),
                });
            }
            if space.pages.len() > limits.max_pages_per_space {
                return Err(SnapshotValidationError::BudgetExceeded(format!(
                    "address space {:?} has {} pages (max {})",
                    space.name,
                    space.pages.len(),
                    limits.max_pages_per_space
                )));
            }
            total_pages = total_pages.saturating_add(space.pages.len());
            if total_pages > limits.max_total_pages {
                return Err(SnapshotValidationError::BudgetExceeded(format!(
                    "total pages {} exceeds budget {}",
                    total_pages, limits.max_total_pages
                )));
            }

            let ps = space.page_size as usize;
            let page_mask = space.page_size - 1;
            for (&page_addr, page) in &space.pages {
                if (page_addr & page_mask) != 0 {
                    return Err(SnapshotValidationError::InvalidPage {
                        space: space.name.clone(),
                        page_addr,
                        reason: format!("page address is not aligned to {}", space.page_size),
                    });
                }
                if page_addr.checked_add(space.page_size - 1).is_none() {
                    return Err(SnapshotValidationError::InvalidPage {
                        space: space.name.clone(),
                        page_addr,
                        reason: "page span overflows u64 address space".to_string(),
                    });
                }
                let page_bytes = match page {
                    MemoryPage::Concrete(data) => {
                        if data.len() != ps {
                            return Err(SnapshotValidationError::InvalidPage {
                                space: space.name.clone(),
                                page_addr,
                                reason: format!(
                                    "concrete page length {} != page_size {}",
                                    data.len(),
                                    ps
                                ),
                            });
                        }
                        data.len()
                    }
                    MemoryPage::Symbolic { concrete, shadow } => {
                        if concrete.len() != ps || shadow.len() != ps {
                            return Err(SnapshotValidationError::InvalidPage {
                                space: space.name.clone(),
                                page_addr,
                                reason: format!(
                                    "symbolic page lengths ({}, {}) != page_size {}",
                                    concrete.len(),
                                    shadow.len(),
                                    ps
                                ),
                            });
                        }
                        concrete.len().saturating_add(
                            shadow
                                .len()
                                .saturating_mul(std::mem::size_of::<Option<u32>>()),
                        )
                    }
                    MemoryPage::ArrayTheory { .. } => 0,
                };
                total_page_bytes = total_page_bytes.saturating_add(page_bytes);
                if total_page_bytes > limits.max_total_page_bytes {
                    return Err(SnapshotValidationError::BudgetExceeded(format!(
                        "total page payload bytes {} exceeds budget {}",
                        total_page_bytes, limits.max_total_page_bytes
                    )));
                }
            }
        }

        let page_map = &self.state.page_map;
        let mappings = page_map.mappings();
        if mappings.len() > limits.max_mappings {
            return Err(SnapshotValidationError::BudgetExceeded(format!(
                "page_map has {} mappings (max {})",
                mappings.len(),
                limits.max_mappings
            )));
        }

        let addr_limit = guest_addr_limit(page_map.is_64bit);
        let mut prev_end: u64 = 0;
        for (idx, mapping) in mappings.iter().enumerate() {
            if mapping.start >= mapping.end {
                return Err(SnapshotValidationError::InvalidPageMap(format!(
                    "mapping[{idx}] has invalid range [0x{:x}, 0x{:x})",
                    mapping.start, mapping.end
                )));
            }
            if (mapping.start & !PAGE_MASK) != 0 || (mapping.end & !PAGE_MASK) != 0 {
                return Err(SnapshotValidationError::InvalidPageMap(format!(
                    "mapping[{idx}] [0x{:x}, 0x{:x}) is not aligned to 0x{:x}",
                    mapping.start, mapping.end, PAGE_SIZE
                )));
            }
            if u128::from(mapping.end) > addr_limit {
                return Err(SnapshotValidationError::InvalidPageMap(format!(
                    "mapping[{idx}] end 0x{:x} exceeds address space bound",
                    mapping.end
                )));
            }
            if (mapping.prot & !ALLOWED_PROT_MASK) != 0 {
                return Err(SnapshotValidationError::InvalidPageMap(format!(
                    "mapping[{idx}] has unknown protection bits 0x{:02x}",
                    mapping.prot
                )));
            }
            if idx > 0 && mapping.start < prev_end {
                return Err(SnapshotValidationError::InvalidPageMap(format!(
                    "mapping[{idx}] starts at 0x{:x} before previous end 0x{:x}",
                    mapping.start, prev_end
                )));
            }
            prev_end = mapping.end;
        }

        if u128::from(page_map.brk_base) > addr_limit || u128::from(page_map.brk) > addr_limit {
            return Err(SnapshotValidationError::InvalidPageMap(
                "brk or brk_base exceeds guest address space bound".to_string(),
            ));
        }
        if page_map.brk_base != 0 && page_map.brk != 0 && page_map.brk < page_map.brk_base {
            return Err(SnapshotValidationError::InvalidPageMap(format!(
                "brk 0x{:x} is below brk_base 0x{:x}",
                page_map.brk, page_map.brk_base
            )));
        }

        if !page_map.is_64bit {
            if self.pc > u64::from(u32::MAX) {
                return Err(SnapshotValidationError::InvalidPageMap(format!(
                    "32-bit snapshot pc 0x{:x} exceeds 32-bit range",
                    self.pc
                )));
            }
            if self.trigger_addr > u64::from(u32::MAX) {
                return Err(SnapshotValidationError::InvalidPageMap(format!(
                    "32-bit snapshot trigger_addr 0x{:x} exceeds 32-bit range",
                    self.trigger_addr
                )));
            }
        }

        if let Some(meta) = &self.metadata {
            if let Some(ptr_size) = meta.pointer_size {
                if !matches!(ptr_size, 4 | 8) {
                    return Err(SnapshotValidationError::ArchitectureMismatch(format!(
                        "unsupported pointer_size {ptr_size}"
                    )));
                }
                if (ptr_size == 8) != page_map.is_64bit {
                    return Err(SnapshotValidationError::ArchitectureMismatch(format!(
                        "metadata pointer_size {} disagrees with page_map.is_64bit={}",
                        ptr_size, page_map.is_64bit
                    )));
                }
            }
            if let Some(endian) = &meta.endian
                && !matches!(endian.as_str(), "little" | "big")
            {
                return Err(SnapshotValidationError::ArchitectureMismatch(format!(
                    "unknown endianness {endian:?}"
                )));
            }
        }

        Ok(())
    }

    /// Validates both self-consistency and compatibility against a live target [`Emulator`].
    pub fn validate_for_emulator(
        &self,
        emu: &Emulator,
        limits: &SnapshotLimits,
    ) -> std::result::Result<(), SnapshotValidationError> {
        self.validate(limits)?;

        let expected_layout = &emu.state.spaces_layout;
        let actual_layout = &self.state.spaces_layout;
        if actual_layout.const_space != expected_layout.const_space
            || actual_layout.unique != expected_layout.unique
            || actual_layout.register != expected_layout.register
            || actual_layout.ram != expected_layout.ram
        {
            return Err(SnapshotValidationError::InvalidSpaceLayout(format!(
                "core space IDs {:?} do not match target emulator {:?}",
                (
                    actual_layout.const_space,
                    actual_layout.unique,
                    actual_layout.register,
                    actual_layout.ram
                ),
                (
                    expected_layout.const_space,
                    expected_layout.unique,
                    expected_layout.register,
                    expected_layout.ram
                )
            )));
        }

        let target_is_64bit = emu.arch.pointer_size == 8;
        if self.state.page_map.is_64bit != target_is_64bit {
            return Err(SnapshotValidationError::ArchitectureMismatch(format!(
                "snapshot is_64bit={} does not match target pointer_size={}",
                self.state.page_map.is_64bit, emu.arch.pointer_size
            )));
        }

        if let Some(meta) = &self.metadata {
            if let Some(arch_name) = &meta.arch_name
                && arch_name != emu.arch.name
            {
                return Err(SnapshotValidationError::ArchitectureMismatch(format!(
                    "snapshot arch {:?} does not match target {:?}",
                    arch_name, emu.arch.name
                )));
            }
            if let Some(ptr_size) = meta.pointer_size
                && ptr_size != emu.arch.pointer_size
            {
                return Err(SnapshotValidationError::ArchitectureMismatch(format!(
                    "snapshot pointer_size {ptr_size} does not match target {}",
                    emu.arch.pointer_size
                )));
            }
            if let Some(endian) = &meta.endian
                && endian != endian_label(emu.arch.endian)
            {
                return Err(SnapshotValidationError::ArchitectureMismatch(format!(
                    "snapshot endian {:?} does not match target {:?}",
                    endian,
                    endian_label(emu.arch.endian)
                )));
            }
            if let Some(binary_hash) = &meta.binary_hash
                && !binary_hash.is_empty()
                && binary_hash != &emu.binary.hash
            {
                return Err(SnapshotValidationError::BinaryMismatch {
                    expected: binary_hash.clone(),
                    actual: emu.binary.hash.clone(),
                });
            }
        }

        Ok(())
    }

    /// Validates first and commits atomically into `emu`.
    ///
    /// On any validation or compatibility failure, `emu` is left completely untouched.
    pub fn try_restore_into(
        mut self,
        emu: &mut Emulator,
    ) -> std::result::Result<(), SnapshotValidationError> {
        self.validate_for_emulator(emu, &SnapshotLimits::default())?;
        self.state.normalize_host_reg_file();

        // Host callbacks and lazy-memory closures are never serialized; keep target hooks intact.
        let hooks = std::mem::take(&mut emu.state.hooks);
        let lazy_memory = emu.state.lazy_memory.take();
        emu.state = self.state;
        emu.state.hooks = hooks;
        emu.state.lazy_memory = lazy_memory;
        // The restored memory may hold different code at an address a cached
        // block was compiled from -- unpacked, patched, or simply another
        // moment of a self-modifying program.
        emu.block_cache.flush_all();
        // Decode-time flow/commit state is not part of the v1 snapshot
        // payload; do not let a later execution's values leak into the
        // restored machine.
        emu.flowing_context = None;
        emu.context_commit_overrides.clear();
        emu.pc = self.pc;
        tracing::info!("Restored snapshot taken at PC=0x{:X}", self.trigger_addr);
        Ok(())
    }

    /// Restores this snapshot into the given emulator instance.
    ///
    /// The snapshot is validated against the default [`SnapshotLimits`] and the
    /// target emulator first; on error the emulator is left untouched. This is
    /// the same operation as [`Self::try_restore_into`].
    pub fn restore_into(
        self,
        emu: &mut Emulator,
    ) -> std::result::Result<(), SnapshotValidationError> {
        self.try_restore_into(emu)
    }

    /// Encodes this snapshot into the versioned `FSSN` v1 envelope.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let envelope = SnapshotEnvelopeV1 {
            state: self.state.clone(),
            pc: self.pc,
            trigger_addr: self.trigger_addr,
            created_at: self.created_at,
            metadata: self.metadata.clone().unwrap_or(SnapshotMetadata {
                arch_name: None,
                pointer_size: Some(if self.state.page_map.is_64bit { 8 } else { 4 }),
                endian: None,
                binary_hash: None,
            }),
        };
        let payload = bincode::options()
            .serialize(&envelope)
            .map_err(|e| anyhow::anyhow!("failed to encode snapshot payload: {e}"))?;
        let digest = sha256(&payload);
        let payload_len = u64::try_from(payload.len())?;

        let mut out = Vec::with_capacity(SNAPSHOT_HEADER_BYTES + payload.len());
        out.extend_from_slice(SNAPSHOT_MAGIC);
        out.extend_from_slice(&SNAPSHOT_FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&payload_len.to_le_bytes());
        out.extend_from_slice(&digest);
        out.extend_from_slice(&payload);
        Ok(out)
    }

    /// Decodes and validates a snapshot from bytes under `limits`.
    pub fn from_bytes_with_limits(
        bytes: &[u8],
        limits: &SnapshotLimits,
    ) -> std::result::Result<Self, SnapshotValidationError> {
        let actual_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if actual_len > limits.max_file_bytes {
            return Err(SnapshotValidationError::PayloadTooLarge {
                actual: actual_len,
                limit: limits.max_file_bytes,
            });
        }

        let snapshot = if bytes.starts_with(SNAPSHOT_MAGIC) {
            if bytes.len() < SNAPSHOT_HEADER_BYTES {
                return Err(SnapshotValidationError::TruncatedEnvelope(format!(
                    "header has {} bytes, expected {SNAPSHOT_HEADER_BYTES}",
                    bytes.len()
                )));
            }
            let version = u32::from_le_bytes(bytes[4..8].try_into().expect("4-byte version slice"));
            if version != SNAPSHOT_FORMAT_VERSION {
                return Err(SnapshotValidationError::UnsupportedVersion { found: version });
            }
            let flags = u32::from_le_bytes(bytes[8..12].try_into().expect("4-byte flags slice"));
            if flags != 0 {
                return Err(SnapshotValidationError::UnsupportedFlags { flags });
            }
            let declared_len =
                u64::from_le_bytes(bytes[12..20].try_into().expect("8-byte length slice"));
            if declared_len > limits.max_decoded_bytes {
                return Err(SnapshotValidationError::PayloadTooLarge {
                    actual: declared_len,
                    limit: limits.max_decoded_bytes,
                });
            }
            let expected_total = u64::try_from(SNAPSHOT_HEADER_BYTES)
                .ok()
                .and_then(|hdr| hdr.checked_add(declared_len))
                .ok_or_else(|| {
                    SnapshotValidationError::TruncatedEnvelope("declared length overflow".into())
                })?;
            if actual_len != expected_total {
                return Err(SnapshotValidationError::TruncatedEnvelope(format!(
                    "expected {expected_total} total bytes from header, got {actual_len}"
                )));
            }

            let expected_digest = &bytes[20..52];
            let payload = &bytes[SNAPSHOT_HEADER_BYTES..];
            if sha256(payload) != expected_digest {
                return Err(SnapshotValidationError::IntegrityMismatch);
            }

            let env: SnapshotEnvelopeV1 = bincode::options()
                .with_limit(limits.max_decoded_bytes)
                .reject_trailing_bytes()
                .deserialize(payload)
                .map_err(|e| SnapshotValidationError::DecodeFailed(e.to_string()))?;

            Self {
                state: env.state,
                pc: env.pc,
                trigger_addr: env.trigger_addr,
                created_at: env.created_at,
                metadata: Some(env.metadata),
            }
        } else {
            if !limits.allow_legacy_unversioned {
                return Err(SnapshotValidationError::LegacyDisallowed);
            }
            // Pre-envelope `save_to_disk` used `bincode::serialize`, i.e. bincode 1.x
            // *fixed-width* integers; the v1 payload above is varint. Do not unify them.
            let raw: RawSnapshotV0 = bincode::options()
                .with_fixint_encoding()
                .with_limit(limits.max_decoded_bytes)
                .reject_trailing_bytes()
                .deserialize(bytes)
                .map_err(|e| SnapshotValidationError::DecodeFailed(e.to_string()))?;

            Self {
                state: raw.state,
                pc: raw.pc,
                trigger_addr: raw.trigger_addr,
                created_at: raw.created_at,
                metadata: None,
            }
        };

        snapshot.validate(limits)?;
        Ok(snapshot)
    }

    /// Saves the snapshot atomically to `path` using the versioned `FSSN` v1 format.
    pub fn save_to_disk(&self, path: impl AsRef<Path>) -> Result<()> {
        let target = path.as_ref();
        let bytes = self.to_bytes()?;
        let parent = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let file_name = target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("snapshot");
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

        let write_result = (|| -> std::io::Result<()> {
            let file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            let mut writer = BufWriter::new(file);
            writer.write_all(&bytes)?;
            writer.flush()?;
            writer.into_inner()?.sync_all()?;
            std::fs::rename(&tmp_path, target)?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err)
                .map_err(|e| anyhow::anyhow!("failed to save snapshot {}: {e}", target.display()));
        }
        Ok(())
    }

    /// Loads and validates a snapshot from `path` under custom [`SnapshotLimits`].
    pub fn load_from_disk_with_limits(
        path: impl AsRef<Path>,
        limits: &SnapshotLimits,
    ) -> std::result::Result<Self, SnapshotValidationError> {
        let file = std::fs::File::open(path)?;
        let meta = file.metadata()?;
        if meta.len() > limits.max_file_bytes {
            return Err(SnapshotValidationError::PayloadTooLarge {
                actual: meta.len(),
                limit: limits.max_file_bytes,
            });
        }
        let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
        file.take(limits.max_file_bytes.saturating_add(1))
            .read_to_end(&mut bytes)?;
        let actual_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if actual_len > limits.max_file_bytes {
            return Err(SnapshotValidationError::PayloadTooLarge {
                actual: actual_len,
                limit: limits.max_file_bytes,
            });
        }
        Self::from_bytes_with_limits(&bytes, limits)
    }

    /// Loads and validates a snapshot from a file on disk using default limits.
    pub fn load_from_disk(path: impl AsRef<Path>) -> Result<Self> {
        Self::load_from_disk_with_limits(path, &SnapshotLimits::default())
            .map_err(|e| anyhow::anyhow!("Failed to load snapshot: {e}"))
    }
}

/// Self-contained FIPS 180-4 SHA-256 digest used for snapshot envelope integrity checks.
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let rem = data.len() % 64;
    let pad_len = if rem < 56 { 56 - rem } else { 120 - rem };
    let mut padded = Vec::with_capacity(data.len() + pad_len + 8);
    padded.extend_from_slice(data);
    padded.push(0x80);
    padded.resize(data.len() + pad_len, 0);
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut digest = [0u8; 32];
    for (idx, word) in h.iter().enumerate() {
        digest[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    digest
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn huge_declared_map_length_in_v1_payload_is_a_decode_error_not_a_panic() {
        // varint marker 253 + u64 length 2^63 for the first map, then no entries.
        let mut payload = vec![253u8];
        payload.extend_from_slice(&(1u64 << 63).to_le_bytes());
        let mut bytes = Vec::new();
        bytes.extend_from_slice(SNAPSHOT_MAGIC);
        bytes.extend_from_slice(&SNAPSHOT_FORMAT_VERSION.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&sha256(&payload));
        bytes.extend_from_slice(&payload);
        let err = EmulatorSnapshot::from_bytes_with_limits(&bytes, &SnapshotLimits::default())
            .err()
            .expect("must reject");
        assert!(
            matches!(err, SnapshotValidationError::DecodeFailed(_)),
            "{err:?}"
        );
    }

    #[test]
    fn sha256_matches_nist_vectors() {
        let hex =
            |digest: [u8; 32]| -> String { digest.iter().map(|b| format!("{b:02x}")).collect() };
        assert_eq!(
            hex(sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
