//! Analysis Snapshot Serialization using Rkyv (Zero-Copy)

use crate::prelude::*;
use fission_loader::loader::{LoadedBinary, LoadedBinaryInner};
use rkyv::rancor::Error as RkyvError;
use std::fs;
use std::path::Path;

/// Save the loaded binary and analysis state to a snapshot file
pub fn save_snapshot(binary: &LoadedBinary, path: &Path) -> Result<()> {
    // Serialize the inner data using rkyv
    let bytes = rkyv::to_bytes::<RkyvError>(binary.inner())
        .map_err(|e| FissionError::other(format!("Serialization failed: {}", e)))?;

    // Write to disk
    fs::write(path, bytes).map_err(|e| FissionError::Io(e))?;

    crate::core::logging::info(&format!("Saved snapshot to {:?}", path));
    Ok(())
}

/// Load a snapshot from a file
pub fn load_snapshot(path: &Path) -> Result<LoadedBinary> {
    let data = fs::read(path).map_err(|e| FissionError::Io(e))?;

    // Validate the archive and deserialize fully into LoadedBinaryInner
    // (deep copy) in one step. rkyv 0.7's checked-access path
    // (rkyv::check_archived_root) is RUSTSEC-2026-0235: shared-pointer
    // validation keyed already-validated pointees by address only, not
    // pointer metadata, so a crafted archive could smuggle a
    // forged-length slice past validation. rkyv 0.8's `from_bytes`
    // includes the fix (metadata is now part of the validation key).
    let inner: LoadedBinaryInner = rkyv::from_bytes::<LoadedBinaryInner, RkyvError>(&data)
        .map_err(|e| FissionError::other(format!("Snapshot deserialize failed: {}", e)))?;

    // Wrap in LoadedBinary for Arc-based COW semantics
    let binary = LoadedBinary::from_inner(inner);

    crate::core::logging::info(&format!("Loaded snapshot from {:?}", path));
    Ok(binary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_loader::loader::types::{DataBuffer, FunctionInfo, LoadedBinaryInner};
    use std::collections::HashMap;
    use std::sync::Arc;

    fn create_dummy_inner() -> LoadedBinaryInner {
        LoadedBinaryInner {
            path: "test.bin".into(),
            hash: "dummy_hash".into(),
            data: Arc::new(DataBuffer::Heap(vec![0x90, 0x90, 0xC3])),
            arch_spec: "unknown".into(),
            entry_point: 0x1000,
            image_base: 0x0,
            functions: vec![FunctionInfo {
                name: "main".into(),
                address: 0x1000,
                size: 3,
                is_export: true,
                is_import: false,
                ..Default::default()
            }],
            sections: vec![],
            is_64bit: true,
            format: "ELF".into(),
            iat_symbols: HashMap::new(),
            global_symbols: HashMap::new(),
            global_symbol_sizes: HashMap::new(),
            relocation_symbols: HashMap::new(),
            pool_records: Vec::new(),
            loader_symbols: Vec::new(),
            user_signatures: Default::default(),
            user_comments: Default::default(),
            user_breakpoints: Vec::new(),
            user_watchpoints: Vec::new(),
            function_addr_index: HashMap::new(),
            function_name_index: HashMap::new(),
            functions_sorted: true,
            inferred_types: vec![],
            architecture: None,
            load_spec: None,
            pdb_debug_info: None,
            string_map: HashMap::new(),
            relocations: vec![],
            rich_header_records: None,
            symbol_versions: HashMap::new(),
            symbol_version_names: HashMap::new(),
            cfg_label_leaders: Vec::new(),
            low_bit_mode_starts: Vec::new(),
            mapped_data_ranges: Vec::new(),
        }
    }

    #[test]
    fn test_snapshot_roundtrip() {
        let inner = create_dummy_inner();
        let binary = LoadedBinary::from_inner(inner.clone());

        // Use tempfile crate if available, or just a temporary path
        let temp_dir = std::env::temp_dir();
        let path = temp_dir.join("fission_test_snapshot.rkyv");

        // Save
        assert!(save_snapshot(&binary, &path).is_ok());

        // Load
        let Ok(loaded) = load_snapshot(&path) else {
            panic!("Failed to load snapshot")
        };

        // Verify key fields
        assert_eq!(loaded.inner().path, inner.path);
        assert_eq!(loaded.inner().hash, inner.hash);
        assert_eq!(loaded.inner().data.as_slice(), inner.data.as_slice());
        assert_eq!(loaded.inner().functions.len(), inner.functions.len());
        assert_eq!(loaded.inner().functions[0].name, inner.functions[0].name);

        // Clean up
        let _ = std::fs::remove_file(path);
    }
}
