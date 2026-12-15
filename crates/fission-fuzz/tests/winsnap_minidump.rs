//! Starting the snapshot harness from a user-mode minidump instead of the
//! capture tool's private `FSNP` file.
//!
//! The dump is written here by `support::minidump` from the same fixture
//! process the dynamic-loading tests use, in the layouts the real tools
//! produce (`.dump /ma` writes a `Memory64List`; `MiniDumpWriteDump` can write
//! a `MemoryList`, with or without a `MemoryInfoList`). The container offsets
//! those writers share were checked against a real Crashpad dump; the x86
//! `CONTEXT` offsets are `winnt.h`'s.

mod support;

use fission_fuzz::harness::{ExecStatus, FuzzTarget};
use fission_fuzz::minidump::{MinidumpOptions, snapshot_from_minidump};
use fission_fuzz::winsnap::{SnapImage, WinSnapHarness, WinSnapOptions};
use support::*;

const PLUGIN: &str = "winsnap_plug.dll";

fn opts() -> MinidumpOptions {
    MinidumpOptions {
        filespec_path: PATH_ADDR,
        ..MinidumpOptions::default()
    }
}

fn harness_from(image: &SnapImage) -> WinSnapHarness {
    WinSnapHarness::build(
        image,
        &WinSnapOptions {
            target_modules: vec!["winsnap_rt.dll".into()],
            files: vec![(PLUGIN.to_string(), fixture(PLUGIN))],
            ..WinSnapOptions::default()
        },
    )
    .expect("the harness builds from the dump")
}

fn run(h: &mut WinSnapHarness, input: &[u8]) -> (ExecStatus, Option<i32>) {
    let s = h.exec(input).expect("exec");
    (s, h.last_return.map(|v| v as i32))
}

#[test]
fn the_dump_gives_the_same_process_the_capture_tool_does() {
    let w = dump_world();
    let dump = minidump(&w, DumpShape::FULL, 0x1234);
    let snap = snapshot_from_minidump(&dump, &opts()).unwrap();
    assert_eq!(snap.fs_base, TEB_BASE, "the thread's TEB");
    assert_eq!(snap.entry, w.entry, "the thread's EIP");
    assert_eq!(
        snap.args[..2],
        [PATH_ADDR, 0],
        "the dwords above the return address at ESP"
    );
    assert_eq!(snap.filespec_path, PATH_ADDR);
    let names: Vec<_> = snap.modules.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names, ["winsnap_host.exe", "winsnap_rt.dll"]);
    assert_eq!(snap.modules[1].path, "C:\\fix\\winsnap_rt.dll");
    assert_eq!(snap.modules[1].base, RT_BASE);
    // Every captured byte is where the process had it.
    for r in &w.regions {
        assert_eq!(
            snap.read(r.base, r.bytes.len()),
            Some(&r.bytes[..]),
            "0x{:x}",
            r.base
        );
    }
    // Protections come through: code executes, the data page does not.
    let prot = |a: u32| snap.regions.iter().find(|r| r.base == a).map(|r| r.protect);
    assert_eq!(prot(HOST_BASE + 0x1000), Some(0x20));
    assert_eq!(prot(DATA_BASE), Some(0x04));
}

#[test]
fn a_dump_runs_the_same_inputs_to_the_same_results_as_the_capture() {
    let w = dump_world();
    let dump = minidump(&w, DumpShape::FULL, 7);
    let from_dump = snapshot_from_minidump(&dump, &opts()).unwrap();
    let from_fsnp = SnapImage::parse(fsnp(&w)).unwrap();
    let (mut a, mut b) = (harness_from(&from_dump), harness_from(&from_fsnp));
    for input in [&b"Hx"[..], b"Pab", b"Pbb", b"PBOOM", b"Mxx", b"Q"] {
        let (ra, rb) = (run(&mut a, input), run(&mut b, input));
        assert_eq!(ra, rb, "input {input:?}");
        assert_eq!(a.last_instructions, b.last_instructions, "input {input:?}");
    }
    // And the answers are the right ones, not merely equal.
    assert_eq!(run(&mut a, b"Hx"), (ExecStatus::Ok, Some(i32::from(b'x'))));
    assert_eq!(run(&mut a, b"Pab"), (ExecStatus::Ok, Some(4306)));
}

#[test]
fn a_memory_list_dump_without_protections_still_runs_the_target() {
    // MiniDumpWriteDump without MiniDumpWithFullMemoryInfo: no page
    // protections. Module images become executable, the rest read-write.
    let w = dump_world();
    let shape = DumpShape {
        memory64: false,
        memory_info: false,
        arch: 0,
    };
    let snap = snapshot_from_minidump(&minidump(&w, shape, 1), &opts()).unwrap();
    let prot = |a: u32| snap.regions.iter().find(|r| r.base == a).map(|r| r.protect);
    assert_eq!(prot(HOST_BASE + 0x1000), Some(0x40), "inside a module");
    assert_eq!(prot(DATA_BASE), Some(0x04), "outside every module");
    let mut h = harness_from(&snap);
    assert_eq!(run(&mut h, b"Pab"), (ExecStatus::Ok, Some(4306)));
}

#[test]
fn an_explicit_thread_entry_and_arguments_override_the_dump() {
    let w = dump_world();
    let dump = minidump(&w, DumpShape::FULL, 99);
    let o = MinidumpOptions {
        thread_id: Some(99),
        entry: Some(0x1234_5678),
        args: Some(vec![1, 2, 3]),
        ..opts()
    };
    let snap = snapshot_from_minidump(&dump, &o).unwrap();
    assert_eq!(
        (snap.entry, snap.args.clone()),
        (0x1234_5678, vec![1, 2, 3])
    );
    let o = MinidumpOptions {
        thread_id: Some(100),
        ..opts()
    };
    let err = snapshot_from_minidump(&dump, &o)
        .err()
        .expect("no thread 100")
        .to_string();
    assert!(err.contains("not in the minidump"), "{err}");
}

#[test]
fn what_it_cannot_read_it_refuses_by_name() {
    let w = dump_world();
    let good = minidump(&w, DumpShape::FULL, 1);
    let why = |bytes: &[u8]| {
        snapshot_from_minidump(bytes, &opts())
            .err()
            .map(|e| format!("{e:#}"))
            .unwrap_or_default()
    };
    // A 32-bit process dumped by a 64-bit tool.
    let wow64 = minidump(
        &w,
        DumpShape {
            arch: 9,
            ..DumpShape::FULL
        },
        1,
    );
    assert!(why(&wow64).contains("WOW64"), "{}", why(&wow64));
    let arm = minidump(
        &w,
        DumpShape {
            arch: 12,
            ..DumpShape::FULL
        },
        1,
    );
    assert!(why(&arm).contains("not x86"), "{}", why(&arm));
    // Not a dump, a cut-off dump, a dump with the wrong version.
    assert!(why(b"hello").contains("cut short") || why(b"hello").contains("MDMP"));
    assert!(why(&[0u8; 64]).contains("MDMP"), "{}", why(&[0u8; 64]));
    assert!(
        why(&good[..good.len() - 8]).contains("cut short"),
        "{}",
        why(&good[..good.len() - 8])
    );
    let mut bad = good.clone();
    bad[4] = 0;
    assert!(why(&bad).contains("version"), "{}", why(&bad));
    // A directory that names a stream past the end of the file.
    let mut bad = good.clone();
    bad[32 + 4..32 + 8].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
    assert!(!why(&bad).is_empty());
    // Every prefix of the dump is refused or parsed, never a panic or a read
    // outside the bytes.
    for n in (0..good.len()).step_by(997) {
        let _ = snapshot_from_minidump(&good[..n], &opts());
    }
}

// ---- hostile dumps: refused by name, never amplified

fn le32(d: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(d[at..at + 4].try_into().unwrap())
}

/// File offset of stream `kind`'s directory entry (`type`, `size`, `rva`).
fn dir_entry(d: &[u8], kind: u32) -> usize {
    let (n, dir) = (le32(d, 8) as usize, le32(d, 12) as usize);
    (0..n)
        .map(|i| dir + 12 * i)
        .find(|&at| le32(d, at) == kind)
        .expect("the stream is in the dump")
}

/// Append `body` as the new stream `kind`, replacing the old one.
fn replace_stream(d: &mut Vec<u8>, kind: u32, body: &[u8]) {
    while d.len() % 4 != 0 {
        d.push(0);
    }
    let at = dir_entry(d, kind);
    let rva = d.len() as u32;
    d.extend_from_slice(body);
    d[at + 4..at + 8].copy_from_slice(&(body.len() as u32).to_le_bytes());
    d[at + 8..at + 12].copy_from_slice(&rva.to_le_bytes());
}

const MEMORY_LIST_ONLY: DumpShape = DumpShape {
    memory64: false,
    memory_info: false,
    arch: 0,
};

/// The `MemoryList` descriptors of `d`: `(base, size, data rva)`.
fn memory_list(d: &[u8]) -> Vec<(u64, u32, u32)> {
    let rva = le32(d, dir_entry(d, 5) + 8) as usize;
    (0..le32(d, rva) as usize)
        .map(|i| {
            let at = rva + 4 + 16 * i;
            (
                u64::from(le32(d, at)) | (u64::from(le32(d, at + 4)) << 32),
                le32(d, at + 8),
                le32(d, at + 12),
            )
        })
        .collect()
}

fn memory_list_body(descs: &[(u64, u32, u32)]) -> Vec<u8> {
    let mut body = (descs.len() as u32).to_le_bytes().to_vec();
    for (base, size, rva) in descs {
        body.extend_from_slice(&base.to_le_bytes());
        body.extend_from_slice(&size.to_le_bytes());
        body.extend_from_slice(&rva.to_le_bytes());
    }
    body
}

fn refusal(d: &[u8]) -> String {
    snapshot_from_minidump(d, &opts())
        .err()
        .map(|e| format!("{e:#}"))
        .unwrap_or_default()
}

#[test]
fn descriptors_that_share_file_bytes_are_refused_not_copied_once_each() {
    // 64 descriptors at 64 distinct addresses over the same bytes of the
    // file: a small file asking for 64 copies of its largest range.
    let mut d = minidump(&dump_world(), MEMORY_LIST_ONLY, 1);
    let &(_, size, rva) = memory_list(&d).iter().max_by_key(|m| m.1).unwrap();
    let step = u64::from(size).div_ceil(0x1000) * 0x1000;
    let descs: Vec<_> = (0..64u64)
        .map(|i| (0x2000_0000 + i * step, size, rva))
        .collect();
    assert!(
        64 * u64::from(size) > d.len() as u64,
        "the copies outweigh the file"
    );
    replace_stream(&mut d, 5, &memory_list_body(&descs));
    let why = refusal(&d);
    assert!(why.contains("share bytes"), "{why}");
}

#[test]
fn ranges_that_share_addresses_are_refused() {
    // Two ranges at one address, each with its own bytes in the file.
    let mut d = minidump(&dump_world(), MEMORY_LIST_ONLY, 1);
    let mut descs = memory_list(&d);
    descs[1].0 = descs[0].0;
    replace_stream(&mut d, 5, &memory_list_body(&descs));
    let why = refusal(&d);
    assert!(why.contains("overlap"), "{why}");
}

#[test]
fn overlapping_memory_info_entries_are_refused() {
    // Each MemoryInfoList entry twice: every run would be cut into its
    // pieces twice over, and mapped twice.
    let mut d = minidump(&dump_world(), DumpShape::FULL, 1);
    let rva = le32(&d, dir_entry(&d, 16) + 8) as usize;
    let count = le32(&d, rva + 8) as usize;
    let entries = d[rva + 16..rva + 16 + 48 * count].to_vec();
    let mut body = d[rva..rva + 16].to_vec();
    body[8..16].copy_from_slice(&(2 * count as u64).to_le_bytes());
    for e in entries.chunks_exact(48) {
        body.extend_from_slice(e);
        body.extend_from_slice(e);
    }
    replace_stream(&mut d, 16, &body);
    let why = refusal(&d);
    assert!(why.contains("MemoryInfoList entries"), "{why}");
}

#[test]
fn guard_and_no_access_pages_are_left_unmapped() {
    // The two lowest stack pages: a guard page, then a no-access page. Both
    // fault on any touch on Windows, so the snapshot leaves them out and the
    // emulator faults on them too; the rest of the stack is there.
    let mut w = dump_world();
    let stack = w.regions.pop().expect("the stack is the last region");
    assert_eq!(stack.base, STACK_BASE);
    for (i, protect) in [(0usize, 0x104u32), (1, 0x01)] {
        w.regions.push(Region {
            base: STACK_BASE + 0x1000 * i as u32,
            protect,
            bytes: stack.bytes[0x1000 * i..0x1000 * (i + 1)].to_vec(),
        });
    }
    w.regions.push(Region {
        base: STACK_BASE + 0x2000,
        protect: 0x04,
        bytes: stack.bytes[0x2000..].to_vec(),
    });
    let snap = snapshot_from_minidump(&minidump(&w, DumpShape::FULL, 1), &opts()).unwrap();
    assert_eq!(snap.read(STACK_BASE, 1), None, "guard page");
    assert_eq!(snap.read(STACK_BASE + 0x1000, 1), None, "no-access page");
    assert!(snap.read(STACK_BASE + 0x2000, 0x1000).is_some());
    assert_eq!(
        snap.args.first(),
        Some(&PATH_ADDR),
        "the frame is still read"
    );
    let mut h = harness_from(&snap);
    assert_eq!(run(&mut h, b"Pab"), (ExecStatus::Ok, Some(4306)));
}
