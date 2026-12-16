#![cfg(feature = "interactive_runtime")]
//! Provenance must be built as spans, never as one record per output byte.
//!
//! This file holds a single test on purpose: it installs a counting global
//! allocator and measures the peak heap use of one `reconstruct_pe_from_acquisition`
//! call, which concurrent tests in the same process would pollute.

use fission_dynamic::debug::forensics::{
    ModuleAcquisitionOptions, PeRebuildOptions, acquire_module_memory,
    reconstruct_pe_from_acquisition,
};
use fission_dynamic::debug::memory::{MemoryError, MemoryManager, MemoryProtection, MemoryRegion};
use fission_dynamic::debug::platform::PlatformMemory;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

struct CountingAlloc;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every method forwards its arguments unchanged to `System` and returns its result. The
// only addition is atomic counter updates, which neither allocate nor unwind.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: `layout` is the caller's, passed on unchanged. `GlobalAlloc::alloc`'s caller
        // already guarantees the non-zero size that `System.alloc` requires.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            note_alloc(layout.size());
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: `layout` is the caller's, passed on unchanged; its non-zero size is guaranteed by
        // `GlobalAlloc::alloc_zeroed`'s caller.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            note_alloc(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` and `layout` are the pair the caller got from this allocator, which only
        // forwards to `System`, so they are valid for `System.dealloc`.
        unsafe { System.dealloc(ptr, layout) };
        CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: `ptr`, `layout` and `new_size` are the caller's, passed on unchanged: `ptr` came
        // from this allocator (that is, from `System`) with `layout`, and `GlobalAlloc::realloc`'s
        // caller guarantees `new_size` is non-zero and does not overflow when rounded up to
        // `layout`'s alignment.
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
            note_alloc(new_size);
        }
        new_ptr
    }
}

fn note_alloc(size: usize) {
    let now = CURRENT.fetch_add(size, Ordering::Relaxed) + size;
    PEAK.fetch_max(now, Ordering::Relaxed);
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

struct HeaderOnlyMemory {
    base: u64,
    bytes: Vec<u8>,
}

impl PlatformMemory for HeaderOnlyMemory {
    fn open_process(&mut self, _pid: u32) -> Result<(), MemoryError> {
        Ok(())
    }

    fn read_into(&self, address: u64, buffer: &mut [u8]) -> Result<usize, MemoryError> {
        let end = self.base + self.bytes.len() as u64;
        if address < self.base || address >= end {
            return Err(MemoryError::Unmapped {
                address,
                size: buffer.len(),
            });
        }
        let off = (address - self.base) as usize;
        let n = buffer.len().min(self.bytes.len() - off);
        buffer[..n].copy_from_slice(&self.bytes[off..off + n]);
        Ok(n)
    }

    fn write(&self, _address: u64, _data: &[u8]) -> Result<usize, MemoryError> {
        Err(MemoryError::WriteFailed {
            address: 0,
            reason: "read-only mock".to_string(),
        })
    }

    fn query_regions(&self) -> Result<Vec<MemoryRegion>, MemoryError> {
        Ok(vec![MemoryRegion {
            base_address: self.base,
            size: self.bytes.len(),
            protection: MemoryProtection::RW,
            name: Some("headers".to_string()),
        }])
    }

    fn is_open(&self) -> bool {
        true
    }
}

/// A PE whose single section header declares `section_size` bytes of raw data
/// that is not in the capture: a hostile header can make the reconstructed image
/// as large as the output cap while the evidence behind it stays tiny.
fn pe_with_huge_declared_section(section_size: u32) -> Vec<u8> {
    let mut h = vec![0u8; 0x400];
    h[0..2].copy_from_slice(b"MZ");
    h[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    h[0x80..0x84].copy_from_slice(b"PE\0\0");
    let file_header = 0x84;
    h[file_header..file_header + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    h[file_header + 2..file_header + 4].copy_from_slice(&1u16.to_le_bytes());
    h[file_header + 16..file_header + 18].copy_from_slice(&0xF0u16.to_le_bytes());
    let optional = file_header + 20;
    h[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    h[optional + 32..optional + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    h[optional + 36..optional + 40].copy_from_slice(&0x200u32.to_le_bytes());
    h[optional + 56..optional + 60].copy_from_slice(&0x2000u32.to_le_bytes());
    h[optional + 60..optional + 64].copy_from_slice(&0x400u32.to_le_bytes());
    let rva_count = optional + 108;
    h[rva_count..rva_count + 4].copy_from_slice(&16u32.to_le_bytes());
    let at = optional + 0xF0;
    h[at..at + 8].copy_from_slice(b".big\0\0\0\0");
    h[at + 8..at + 12].copy_from_slice(&section_size.to_le_bytes()); // VirtualSize
    h[at + 12..at + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
    h[at + 16..at + 20].copy_from_slice(&section_size.to_le_bytes()); // SizeOfRawData
    h[at + 20..at + 24].copy_from_slice(&0x400u32.to_le_bytes()); // PointerToRawData
    h[at + 36..at + 40].copy_from_slice(&0xC000_0040u32.to_le_bytes());
    h
}

#[test]
fn large_declared_section_does_not_allocate_per_byte_provenance() {
    const SECTION: u32 = 16 * 1024 * 1024;
    let base = 0x1_4000_0000u64;
    let mut headers = pe_with_huge_declared_section(SECTION);
    headers.resize(0x1000, 0);
    let mut mm = MemoryManager::with_backend(HeaderOnlyMemory {
        base,
        bytes: headers,
    });
    let acquisition = acquire_module_memory(
        &mut mm,
        base,
        &ModuleAcquisitionOptions {
            explicit_span_bytes: Some(0x1000),
            ..Default::default()
        },
    )
    .expect("acquire headers");

    let before = CURRENT.load(Ordering::Relaxed);
    PEAK.store(before, Ordering::Relaxed);
    let derived = reconstruct_pe_from_acquisition(&acquisition, &PeRebuildOptions::default())
        .expect("reconstruct PE");
    let peak_over_baseline = PEAK.load(Ordering::Relaxed) - before;

    let file_len = derived.bytes.len();
    assert_eq!(file_len, 0x400 + SECTION as usize);

    // Provenance is a handful of spans, not one record per output byte.
    assert!(
        derived.manifest.byte_provenance.len() <= 8,
        "unexpected span count {}",
        derived.manifest.byte_provenance.len()
    );
    derived
        .manifest
        .validate_provenance(file_len as u64)
        .expect("provenance partitions the image");

    // The image buffer itself is the only allocation proportional to the output.
    // Per-byte provenance records are tens of bytes each, so they would push the
    // peak far past twice the image size.
    assert!(
        peak_over_baseline < file_len * 2,
        "peak heap {peak_over_baseline} for a {file_len}-byte image"
    );
}
