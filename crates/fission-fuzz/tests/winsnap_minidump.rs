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

use fission_fuzz::harness::ExecStatus;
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
        &fixture_path("winsnap_host.exe"),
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
