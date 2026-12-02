//! Differential correctness, COW invalidation, overlap safety, and latency
//! measurement tests for [`ExecutionSectionIndex`] and
//! [`ExecutionSectionCursor`] (#1192).

use fission_loader::loader::{
    DataBuffer, ExecutionSectionCursor, ExecutionSectionIndex, LoadedBinary, LoadedBinaryBuilder,
    SectionInfo,
};
use std::collections::BTreeSet;
use std::hint::black_box;
use std::time::Instant;

#[derive(Clone, Copy)]
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn pick(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }
}

fn make_section(
    name: String,
    va: u64,
    vsize: u64,
    file_offset: u64,
    file_size: u64,
    is_executable: bool,
) -> SectionInfo {
    SectionInfo {
        name,
        virtual_address: va,
        virtual_size: vsize,
        file_offset,
        file_size,
        is_executable,
        is_readable: true,
        is_writable: !is_executable,
    }
}

fn verify_address_parity(
    binary: &LoadedBinary,
    forced_index: &ExecutionSectionIndex,
    cursor_auto: &mut ExecutionSectionCursor<'_>,
    cursor_forced: &mut ExecutionSectionCursor<'_>,
    address: u64,
    context: &str,
) {
    let ref_exec = binary
        .executable_section_containing_reference(address)
        .map(|s| (&s.name, s.virtual_address, s.file_offset));
    let api_exec = binary
        .executable_section_containing(address)
        .map(|s| (&s.name, s.virtual_address, s.file_offset));
    let idx_exec = forced_index
        .executable_section_idx(address)
        .and_then(|i| binary.sections.get(i))
        .map(|s| (&s.name, s.virtual_address, s.file_offset));
    let cur_auto_exec = cursor_auto
        .executable_section_containing(address)
        .map(|s| (&s.name, s.virtual_address, s.file_offset));
    let cur_forced_exec = cursor_forced
        .executable_section_containing(address)
        .map(|s| (&s.name, s.virtual_address, s.file_offset));

    assert_eq!(api_exec, ref_exec, "{context}: api_exec at {address:#x}");
    assert_eq!(idx_exec, ref_exec, "{context}: idx_exec at {address:#x}");
    assert_eq!(
        cur_auto_exec, ref_exec,
        "{context}: cur_auto_exec at {address:#x}"
    );
    assert_eq!(
        cur_forced_exec, ref_exec,
        "{context}: cur_forced_exec at {address:#x}"
    );

    let ref_any = binary
        .section_containing_for_execution_reference(address)
        .map(|s| (&s.name, s.virtual_address, s.file_offset));
    let api_any = binary
        .section_containing_for_execution(address)
        .map(|s| (&s.name, s.virtual_address, s.file_offset));
    let idx_any = forced_index
        .execution_section_idx(address)
        .and_then(|i| binary.sections.get(i))
        .map(|s| (&s.name, s.virtual_address, s.file_offset));
    let cur_auto_any = cursor_auto
        .section_containing_for_execution(address)
        .map(|s| (&s.name, s.virtual_address, s.file_offset));
    let cur_forced_any = cursor_forced
        .section_containing_for_execution(address)
        .map(|s| (&s.name, s.virtual_address, s.file_offset));

    assert_eq!(api_any, ref_any, "{context}: api_any at {address:#x}");
    assert_eq!(idx_any, ref_any, "{context}: idx_any at {address:#x}");
    assert_eq!(
        cur_auto_any, ref_any,
        "{context}: cur_auto_any at {address:#x}"
    );
    assert_eq!(
        cur_forced_any, ref_any,
        "{context}: cur_forced_any at {address:#x}"
    );

    // Also verify byte views and available execution bytes agree identically.
    assert_eq!(
        cursor_forced.view_executable_bytes(address, 16),
        binary.view_executable_bytes(address, 16),
        "{context}: view_executable_bytes at {address:#x}"
    );
    assert_eq!(
        cursor_forced.available_execution_bytes(address),
        binary.available_execution_bytes(address),
        "{context}: available_execution_bytes at {address:#x}"
    );
}

#[test]
fn randomized_section_layouts_match_reference_scan_exactly() {
    let data = (0..4096).map(|i| (i & 0xff) as u8).collect::<Vec<u8>>();

    for &count in &[0usize, 1, 8, 16, 17, 64, 512] {
        let mut rng = Rng(0xA5A5_1234_5678_0001u64.wrapping_add(count as u64 * 97));
        let mut builder =
            LoadedBinaryBuilder::new(format!("rand_{count}.bin"), DataBuffer::Heap(data.clone()))
                .format("ELF");

        let mut sections = Vec::with_capacity(count);
        for i in 0..count {
            let mode = rng.pick(8);
            let va = match mode {
                0 => 0,               // Relocatable placeholder VA=0 overlapping
                1 => u64::MAX - 0x40, // High address / saturating extent
                _ => 0x1000 + (rng.pick(24) as u64) * 0x40,
            };
            let vsize = match mode {
                2 => 0,                                 // Zero virtual size -> falls back to file_size
                3 => 0x100,                             // Partial-file / expanded BSS tail
                4 if va >= u64::MAX - 0x40 => u64::MAX, // Extent saturating at u64::MAX
                _ => (rng.pick(5) as u64) * 0x30,
            };
            let file_size = match mode {
                3 => 0,    // Pure .bss
                5 => 0x20, // Short file vs larger virtual_size
                _ => (rng.pick(4) as u64) * 0x20,
            };
            // Deliberately reuse a small pool of file_offsets so ties happen frequently.
            let file_offset = (rng.pick(6) as u64) * 0x80;
            let is_exec = rng.pick(2) == 0;
            sections.push(make_section(
                format!(".sec_{i}"),
                va,
                vsize,
                file_offset,
                file_size,
                is_exec,
            ));
        }

        builder = builder.add_sections(sections);
        let binary = builder.build().expect("valid randomized binary");
        let forced_index = binary.build_execution_section_index();
        assert!(forced_index.matches(&binary));

        let mut probes = BTreeSet::new();
        probes.insert(0);
        probes.insert(1);
        probes.insert(u64::MAX);
        probes.insert(u64::MAX - 1);
        for s in &binary.sections {
            let size = if s.virtual_size > 0 {
                s.virtual_size
            } else {
                s.file_size
            };
            probes.insert(s.virtual_address);
            probes.insert(s.virtual_address.saturating_sub(1));
            probes.insert(s.virtual_address.saturating_add(size / 2));
            probes.insert(s.virtual_address.saturating_add(size.saturating_sub(1)));
            probes.insert(s.virtual_address.saturating_add(size));
        }
        for _ in 0..32 {
            probes.insert(0x0ff0 + (rng.pick(0x600) as u64));
        }

        let mut cursor_auto = binary.execution_cursor();
        let mut cursor_forced = ExecutionSectionCursor::with_forced_index(&binary);
        let ctx = format!("count={count}");
        for &addr in &probes {
            verify_address_parity(
                &binary,
                &forced_index,
                &mut cursor_auto,
                &mut cursor_forced,
                addr,
                &ctx,
            );
        }
    }
}

#[test]
fn index_invalidates_automatically_after_mapping_edits_sort_or_patch() {
    let mut data = vec![0x90u8; 0x4000];
    data[0x1000] = 0xAA;
    data[0x2000] = 0xBB;

    let mut sections = Vec::new();
    // 20 sections (> SMALL_SECTION_SCAN_THRESHOLD = 16) so the cached index activates.
    for i in 0..20usize {
        sections.push(make_section(
            format!(".s{i}"),
            0x10_000 + (i as u64) * 0x100,
            0x80,
            0x1000,
            0x80,
            true,
        ));
    }

    let mut binary = LoadedBinaryBuilder::new("edit.bin".into(), DataBuffer::Heap(data))
        .format("ELF")
        .add_sections(sections)
        .build()
        .expect("build");

    // Warm index on `0x10_010` (.s0).
    let s0 = binary.executable_section_containing(0x10_010).unwrap();
    assert_eq!(s0.name, ".s0");
    let token_before = binary.storage_token();

    // Clone shares storage & token cleanly until mutated.
    let mut clone_b = binary.clone();
    assert!(token_before.matches(&clone_b));
    assert_eq!(
        clone_b
            .executable_section_containing(0x10_010)
            .unwrap()
            .name,
        ".s0"
    );

    // Mutate clone_b via DerefMut: add overlapping executable section at 0x10_000 with lower file_offset!
    clone_b.sections.push(make_section(
        ".override".into(),
        0x10_000,
        0x80,
        0x2000,
        0x80,
        true,
    ));
    clone_b.sections[0].file_offset = 0x3000;
    assert!(!token_before.matches(&clone_b));
    assert_eq!(
        clone_b
            .executable_section_containing(0x10_010)
            .unwrap()
            .name,
        ".override"
    );
    // Original must be untouched!
    assert!(token_before.matches(&binary));
    assert_eq!(
        binary.executable_section_containing(0x10_010).unwrap().name,
        ".s0"
    );

    // Verify sort_sections() + remove + patch_bytes() all invalidate stale cached index.
    binary.sections[5].virtual_address = 0x10_000;
    binary.sections[5].file_offset = 0x100;
    binary.sort_sections();
    assert_eq!(
        binary.executable_section_containing(0x10_010).unwrap().name,
        ".s5"
    );
    assert_eq!(
        binary
            .executable_section_containing(0x10_010)
            .map(|s| &s.name),
        binary
            .executable_section_containing_reference(0x10_010)
            .map(|s| &s.name),
    );

    let tok_pre_patch = binary.storage_token();
    assert!(binary.patch_bytes(0x100, &[0xCC, 0xCC]).is_some());
    assert!(!tok_pre_patch.matches(&binary));
}

#[test]
fn cursor_overlap_safety_and_locality_hits() {
    let data = vec![0x90u8; 0x2000];
    // Disjoint 24 sections: sequential hits use cursor_hits without touching index again.
    let mut disjoint_sections = Vec::new();
    for i in 0..24u64 {
        disjoint_sections.push(make_section(
            format!(".text_{i}"),
            0x1000 + i * 0x100,
            0x80,
            i * 0x80,
            0x80,
            true,
        ));
    }
    let disjoint = LoadedBinaryBuilder::new("disjoint.bin".into(), DataBuffer::Heap(data.clone()))
        .add_sections(disjoint_sections)
        .build()
        .unwrap();
    let mut cur = disjoint.execution_cursor();
    assert!(!cur.index().unwrap().has_exec_overlaps());
    for off in 0..16u64 {
        let sec = cur.executable_section_containing(0x1000 + off * 4).unwrap();
        assert_eq!(sec.name, ".text_0");
    }
    assert_eq!(cur.stats().index_hits, 1);
    assert_eq!(cur.stats().cursor_hits, 15);

    // Overlapping executable sections: section `.outer` covers 0x1000..0x1080 (file_offset=0x400),
    // section `.inner` covers 0x1020..0x1060 (file_offset=0x100).
    // Stepping sequentially from 0x1004 (.outer) into 0x1024 (.inner MUST win!) must NEVER take a stale cursor hit.
    let mut overlap_sections = vec![
        make_section(".outer".into(), 0x1000, 0x80, 0x400, 0x80, true),
        make_section(".inner".into(), 0x1020, 0x40, 0x100, 0x40, true),
    ];
    for i in 0..20u64 {
        overlap_sections.push(make_section(
            format!(".pad_{i}"),
            0x5000 + i * 0x100,
            0x40,
            0x800,
            0x40,
            false,
        ));
    }
    let overlapping = LoadedBinaryBuilder::new("overlap.bin".into(), DataBuffer::Heap(data))
        .add_sections(overlap_sections)
        .build()
        .unwrap();
    let mut overlap_cur = overlapping.execution_cursor();
    assert!(overlap_cur.index().unwrap().has_exec_overlaps());
    assert_eq!(
        overlap_cur
            .executable_section_containing(0x1004)
            .unwrap()
            .name,
        ".outer"
    );
    assert_eq!(
        overlap_cur
            .executable_section_containing(0x1024)
            .unwrap()
            .name,
        ".inner"
    );
    assert_eq!(overlap_cur.stats().cursor_hits, 0);
}

#[test]
#[ignore = "timing report without assertions (2-3 s); run with --ignored --nocapture"]
fn measure_index_construction_lookup_latency_and_memory_across_cardinalities() {
    let data = vec![0x90u8; 4096];

    for &count in &[4usize, 16, 64, 512, 2000] {
        let mut sections = Vec::with_capacity(count);
        for i in 0..count {
            sections.push(make_section(
                format!(".sec_{i}"),
                0x1_0000 + (i as u64) * 0x100,
                0x80,
                0x100,
                0x80,
                i % 2 == 0,
            ));
        }
        let binary =
            LoadedBinaryBuilder::new(format!("bench_{count}"), DataBuffer::Heap(data.clone()))
                .add_sections(sections)
                .build()
                .unwrap();

        let queries: Vec<u64> = (0..4000)
            .map(|i| 0x1_0000 + ((i * 37) % count) as u64 * 0x100 + ((i % 16) as u64) * 4)
            .collect();

        let t_build = Instant::now();
        let idx = binary.build_execution_section_index();
        let build_ns = t_build.elapsed().as_nanos();

        let t_ref = Instant::now();
        for &addr in &queries {
            black_box(
                binary
                    .executable_section_containing_reference(addr)
                    .map(|s| s.file_offset),
            );
        }
        let ref_ns_per_lookup = t_ref.elapsed().as_nanos() as f64 / queries.len() as f64;

        let t_idx = Instant::now();
        for &addr in &queries {
            black_box(idx.executable_section_idx(addr));
        }
        let idx_ns_per_lookup = t_idx.elapsed().as_nanos() as f64 / queries.len() as f64;

        let mut cursor = ExecutionSectionCursor::with_forced_index(&binary);
        let seq_queries: Vec<u64> = (0..4000)
            .map(|i| 0x1_0000 + ((i / 16) * 2 % count) as u64 * 0x100 + ((i % 16) as u64) * 4)
            .collect();
        let t_cur = Instant::now();
        for &addr in &seq_queries {
            black_box(
                cursor
                    .executable_section_containing(addr)
                    .map(|s| s.file_offset),
            );
        }
        let cur_ns_per_lookup = t_cur.elapsed().as_nanos() as f64 / seq_queries.len() as f64;

        eprintln!(
            "[#1192 sections={count}] build_ns={build_ns}, index_bytes={}, ref_ns={ref_ns_per_lookup:.1}, index_ns={idx_ns_per_lookup:.1}, seq_cursor_ns={cur_ns_per_lookup:.1}, cursor_hits={}/{}",
            idx.estimated_bytes(),
            cursor.stats().cursor_hits,
            cursor.stats().lookups,
        );
    }

    // Real binary (current test executable) parity & index stats.
    let exe_path = std::env::current_exe().expect("current test executable");
    let exe_bin = LoadedBinary::from_file(&exe_path).expect("load current test executable");
    let exe_idx = exe_bin.build_execution_section_index();
    let mut exe_cursor = exe_bin.execution_cursor();
    for sec in &exe_bin.sections {
        verify_address_parity(
            &exe_bin,
            &exe_idx,
            &mut exe_cursor,
            &mut ExecutionSectionCursor::with_forced_index(&exe_bin),
            sec.virtual_address,
            "current_exe section start",
        );
    }
    eprintln!(
        "[#1192 current_exe] sections={}, exec_sections={}, exec_overlaps={}, all_overlaps={}, index_bytes={}",
        exe_idx.section_count(),
        exe_idx.exec_section_count(),
        exe_idx.has_exec_overlaps(),
        exe_idx.has_all_overlaps(),
        exe_idx.estimated_bytes(),
    );
}
