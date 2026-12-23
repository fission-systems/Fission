//! Microbenchmarks for `fission-loader` format routing, minimal ELF parsing,
//! byte-reader primitives, string scanning, and symbol demangling.
//!
//! Uses only synthetic in-code byte buffers; no external fixtures are read.
//!
//! Run with: `cargo bench --profile quick-release -p fission-loader --bench throughput`

use fission_loader::detector::{DetectionType, detect};
use fission_loader::loader::demangle::demangle;
use fission_loader::loader::pipeline::{DetectedFormat, LoaderPipeline, LoaderRoute};
use fission_loader::loader::reader::ByteReader;
use fission_loader::loader::strings::scan_ascii_strings;
use fission_loader::loader::types::{DataBuffer, FunctionInfo, LoadedBinaryBuilder, SectionInfo};
use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

struct CountingAllocator;

static ALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);
static DEALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every method forwards its arguments unchanged to `System` and returns its result. The
// only addition is atomic counter updates, which neither allocate nor unwind.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        // SAFETY: `layout` is the caller's, passed on unchanged. `GlobalAlloc::alloc`'s caller
        // already guarantees the non-zero size that `System.alloc` requires.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        DEALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: `ptr` and `layout` are the pair the caller got from this allocator, which only
        // forwards to `System`, so they are valid for `System.dealloc`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(new_size, Ordering::Relaxed);
        // SAFETY: `ptr`, `layout` and `new_size` are the caller's, passed on unchanged: `ptr` came
        // from this allocator (that is, from `System`) with `layout`, and `GlobalAlloc::realloc`'s
        // caller guarantees `new_size` is non-zero and does not overflow when rounded up to
        // `layout`'s alignment.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

fn measure(name: &str, iters: usize, mut f: impl FnMut()) {
    // Warmup
    for _ in 0..iters.min(50) {
        f();
    }
    let mut samples_ns = Vec::with_capacity(iters);
    let total_start = Instant::now();
    for _ in 0..iters {
        let start = Instant::now();
        f();
        samples_ns.push(start.elapsed().as_nanos());
    }
    let total = total_start.elapsed();
    samples_ns.sort_unstable();
    let min_ns = samples_ns[0];
    let p50_ns = samples_ns[samples_ns.len() / 2];
    let p95_ns = samples_ns[(samples_ns.len() * 95) / 100];
    let mean_ns = total.as_nanos() / iters as u128;
    let ops_per_sec = (iters as f64) / total.as_secs_f64();
    println!(
        "{name:<36} iters={iters:<6} mean={mean_ns:>7}ns  p50={p50_ns:>7}ns  p95={p95_ns:>7}ns  min={min_ns:>7}ns  ({ops_per_sec:>10.1} ops/s)"
    );
}

fn measure_alloc(name: &str, iters: usize, mut f: impl FnMut()) {
    for _ in 0..iters.min(20) {
        f();
    }
    let mut calls = 0u128;
    let mut bytes = 0u128;
    let mut deallocs = 0u128;
    for _ in 0..iters {
        let c0 = ALLOC_CALLS.load(Ordering::Relaxed);
        let b0 = ALLOC_BYTES.load(Ordering::Relaxed);
        let d0 = DEALLOC_CALLS.load(Ordering::Relaxed);
        f();
        black_box(());
        calls += ALLOC_CALLS.load(Ordering::Relaxed).saturating_sub(c0) as u128;
        bytes += ALLOC_BYTES.load(Ordering::Relaxed).saturating_sub(b0) as u128;
        deallocs += DEALLOC_CALLS.load(Ordering::Relaxed).saturating_sub(d0) as u128;
    }
    println!(
        "{name:<36} iters={iters:<6} allocs/op={:>8.2}  bytes/op={:>10.1}  deallocs/op={:>8.2}",
        calls as f64 / iters as f64,
        bytes as f64 / iters as f64,
        deallocs as f64 / iters as f64
    );
}

/// Minimal stripped x86-64 ELF with two PT_LOAD program headers, modelled on
/// the loader's synthetic stripped-ELF test.
fn synthetic_elf64() -> Vec<u8> {
    let mut data = vec![0u8; 4096];
    data[0..4].copy_from_slice(b"\x7fELF");
    data[4] = 2; // 64-bit
    data[5] = 1; // little-endian
    data[6] = 1; // version
    data[7] = 0; // System V ABI

    data[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    data[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    data[20..24].copy_from_slice(&1u32.to_le_bytes());
    data[24..32].copy_from_slice(&0x401000u64.to_le_bytes()); // entry
    data[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
    data[52..54].copy_from_slice(&64u16.to_le_bytes()); // ehsize
    data[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
    data[56..58].copy_from_slice(&2u16.to_le_bytes()); // phnum

    // PT_LOAD R+X at offset 64
    data[64..68].copy_from_slice(&1u32.to_le_bytes());
    data[68..72].copy_from_slice(&5u32.to_le_bytes());
    data[72..80].copy_from_slice(&0u64.to_le_bytes());
    data[80..88].copy_from_slice(&0x400000u64.to_le_bytes());
    data[96..104].copy_from_slice(&0x1000u64.to_le_bytes());
    data[104..112].copy_from_slice(&0x1000u64.to_le_bytes());

    // PT_LOAD R+W at offset 120
    data[120..124].copy_from_slice(&1u32.to_le_bytes());
    data[124..128].copy_from_slice(&6u32.to_le_bytes());
    data[128..136].copy_from_slice(&0x1000u64.to_le_bytes());
    data[136..144].copy_from_slice(&0x402000u64.to_le_bytes());
    data[152..160].copy_from_slice(&0x500u64.to_le_bytes());
    data[160..168].copy_from_slice(&0x800u64.to_le_bytes());
    data
}

fn synthetic_pe64() -> Vec<u8> {
    let mut data = vec![0u8; 512];
    data[0..2].copy_from_slice(b"MZ");
    data[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    data[0x80..0x84].copy_from_slice(b"PE\0\0");
    data[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // COFF machine
    data
}

fn synthetic_cstr_blob() -> Vec<u8> {
    synthetic_cstr_blob_n(4096)
}

fn synthetic_cstr_blob_n(size: usize) -> Vec<u8> {
    let mut data = Vec::with_capacity(size);
    let mut i = 0usize;
    while data.len() < size {
        data.extend_from_slice(
            format!("benchmark string number {i:02}: status=%d error=%s path=/tmp/file").as_bytes(),
        );
        data.push(0);
        i += 1;
    }
    data.truncate(size);
    if let Some(last) = data.last_mut() {
        *last = 0;
    }
    data
}

fn synthetic_loaded_binary() -> fission_loader::LoadedBinary {
    let mut data = vec![0u8; 4096];
    let strings = b"GCC: (GNU) 13.2.0\0Microsoft Visual C++\0UPX!\0";
    data[0x200..0x200 + strings.len()].copy_from_slice(strings);
    let mut builder = LoadedBinaryBuilder::new("bench.exe".to_string(), DataBuffer::Heap(data))
        .format("PE")
        .is_64bit(true)
        .image_base(0x140000000)
        .entry_point(0x140001000)
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0x140001000,
            virtual_size: 0x800,
            file_offset: 0x400,
            file_size: 0x800,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .add_section(SectionInfo {
            name: ".rdata".to_string(),
            virtual_address: 0x140002000,
            virtual_size: 0x400,
            file_offset: 0x200,
            file_size: 0x400,
            is_executable: false,
            is_readable: true,
            is_writable: false,
        })
        .add_function(FunctionInfo {
            name: "main".to_string(),
            address: 0x140001000,
            size: 0x40,
            is_export: true,
            is_import: false,
            origin: Some("symbol".to_string()),
            kind: Some("code".to_string()),
            source_section: Some(".text".to_string()),
            external_library: None,
            is_thunk_like: false,
            thunk_target: None,
        });
    builder = builder.add_iat_symbol(0x140003000, "CreateFileW".to_string());
    builder = builder.add_global_symbol(0x140004000, "g_bench_state".to_string());
    builder.build().expect("synthetic binary builds")
}

fn measure_byte_views() {
    let binary = synthetic_loaded_binary();
    let address = binary.entry_point;
    for size in [8usize, 32, 256, 2048] {
        let owned = || {
            black_box(
                binary
                    .get_bytes(black_box(address), black_box(size))
                    .unwrap(),
            );
        };
        let borrowed = || {
            black_box(
                binary
                    .view_bytes(black_box(address), black_box(size))
                    .unwrap(),
            );
        };
        assert_eq!(
            binary.get_bytes(address, size).unwrap(),
            binary.view_bytes(address, size).unwrap()
        );
        measure(&format!("read_owned_{size}"), 5000, owned);
        measure(&format!("read_borrowed_{size}"), 5000, borrowed);
        measure_alloc(&format!("alloc_read_owned_{size}"), 1000, owned);
        measure_alloc(&format!("alloc_read_borrowed_{size}"), 1000, borrowed);
    }
    measure("read_scalar_u64", 5000, || {
        black_box(binary.read_u64(black_box(address)).unwrap());
    });
    measure_alloc("alloc_read_scalar_u64", 1000, || {
        black_box(binary.read_u64(black_box(address)).unwrap());
    });
}

fn main() {
    measure_byte_views();
    let elf = synthetic_elf64();
    let pe = synthetic_pe64();
    let te = b"VZbenchmark-te-header\x00\x00\x00\x00".to_vec();
    let wasm = b"\0asm\x01\0\0\0".to_vec();
    let macho = [0xcf, 0xfa, 0xed, 0xfe, 0u8, 0, 0, 0].to_vec();

    measure("route_elf64", 100_000, || {
        let route = LoaderPipeline::route(black_box(&elf)).unwrap();
        assert!(matches!(
            route,
            LoaderRoute::Executable(DetectedFormat::Elf)
        ));
    });

    measure("route_pe64", 100_000, || {
        let route = LoaderPipeline::route(black_box(&pe)).unwrap();
        assert!(matches!(route, LoaderRoute::Executable(DetectedFormat::Pe)));
    });

    measure("route_te", 100_000, || {
        let route = LoaderPipeline::route(black_box(&te)).unwrap();
        assert!(matches!(route, LoaderRoute::Executable(DetectedFormat::Te)));
    });

    measure("route_wasm", 100_000, || {
        let route = LoaderPipeline::route(black_box(&wasm)).unwrap();
        assert!(matches!(
            route,
            LoaderRoute::Executable(DetectedFormat::Wasm)
        ));
    });

    measure("route_macho64", 100_000, || {
        let route = LoaderPipeline::route(black_box(&macho)).unwrap();
        assert!(matches!(
            route,
            LoaderRoute::Executable(DetectedFormat::MachO)
        ));
    });

    measure("load_synthetic_elf64", 2_000, || {
        let binary = LoaderPipeline::load(
            DataBuffer::Heap(black_box(elf.clone())),
            "bench.elf".to_string(),
        )
        .unwrap();
        black_box((binary.sections.len(), binary.entry_point));
    });

    let header_elf = synthetic_elf64();
    measure("byte_reader_elf_header", 200_000, || {
        let r = ByteReader::little(black_box(&header_elf));
        let v = (r.u16(18).unwrap(), r.u64(24).unwrap(), r.u64(32).unwrap());
        black_box(v);
    });

    let blob = synthetic_cstr_blob();
    measure("scan_ascii_strings_4k", 5_000, || {
        let strings = scan_ascii_strings(black_box(&blob), 0x140002000);
        black_box(strings.len());
    });

    let syms = [
        "_ZN4core3ptr42drop_in_place$LT$alloc..string..String$GT$17h1234567890abcdefE",
        "_ZNKSt6vectorIiSaIiEE4sizeEv",
        "_DllMain@12",
        "?benchmark_helper@@YA_KH@Z",
    ];
    let owned: Vec<String> = syms.iter().map(|s| s.to_string()).collect();
    measure("demangle_mixed_symbols", 20_000, || {
        for name in &owned {
            black_box(demangle(black_box(name.as_str())));
        }
    });

    let binary = synthetic_loaded_binary();
    measure("detector_detect_pe", 2_000, || {
        let result = detect(black_box(&binary));
        let packers = result.by_type(DetectionType::Packer).len();
        black_box((result.detections.len(), packers));
    });

    for size in [4096usize, 16384, 65536] {
        let bench_blob = synthetic_cstr_blob_n(size);
        let iters = match size {
            4096 => 2_000,
            16384 => 700,
            _ => 200,
        };
        let name = format!("scaling_scan_strings_n{size}");
        measure(&name, iters, || {
            let strings = scan_ascii_strings(black_box(&bench_blob), 0x140002000);
            black_box(strings.len());
        });
    }

    for count in [4usize, 16, 64] {
        let names: Vec<String> = (0..count)
            .map(|i| syms[i % syms.len()].to_string())
            .collect();
        let iters = match count {
            4 => 10_000,
            16 => 3_000,
            _ => 800,
        };
        let name = format!("scaling_demangle_batch_n{count}");
        measure(&name, iters, || {
            let mut total = 0usize;
            for symbol in &names {
                total += demangle(black_box(symbol.as_str())).len();
            }
            black_box(total);
        });
    }

    for count in [1usize, 16, 64] {
        let route_inputs: Vec<Vec<u8>> = (0..count)
            .map(|i| {
                let mut bytes = synthetic_elf64();
                bytes[24] ^= (i & 0xff) as u8;
                bytes
            })
            .collect();
        let iters = match count {
            1 => 100_000,
            16 => 10_000,
            _ => 2_500,
        };
        let name = format!("scaling_route_elf_batch_n{count}");
        measure(&name, iters, || {
            let mut matched = 0usize;
            for bytes in &route_inputs {
                if matches!(
                    LoaderPipeline::route(black_box(bytes.as_slice())).unwrap(),
                    LoaderRoute::Executable(DetectedFormat::Elf)
                ) {
                    matched += 1;
                }
            }
            black_box(matched);
        });
    }

    measure_alloc("alloc_scan_strings_4k", 500, || {
        let strings = scan_ascii_strings(black_box(&blob), 0x140002000);
        black_box(strings.len());
    });
    measure_alloc("alloc_demangle_cpp_symbol", 5_000, || {
        let rendered = demangle(black_box(syms[0]));
        black_box(rendered.len());
    });
    measure_alloc("alloc_detector_detect_pe", 100, || {
        let result = detect(black_box(&binary));
        black_box(result.detections.len());
    });
}
