//! What holds for every report, and for damaged files.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use fission_model::{AnalyzeError, Options, Report, Verdict, analyze, sniff};

use common::{CALL_LEN_P0, gguf, safetensors, safetensors_pickle, zip_end_record};

/// Counts, for each thread, the heap bytes it holds and the most it has held,
/// so that tests running beside each other do not disturb a measurement.
struct PeakAllocator;

thread_local! {
    static HELD: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
}

fn hold(bytes: isize) {
    // Nothing to count once the thread's locals are gone.
    let _ = HELD.try_with(|held| {
        let now = held.get().saturating_add(bytes);
        held.set(now);
        let _ = PEAK.try_with(|peak| peak.set(peak.get().max(now)));
    });
}

// SAFETY: both methods pass their arguments to `System` unchanged and return
// what it returns. The counters are thread-local cells without destructors,
// which neither allocate nor unwind.
unsafe impl GlobalAlloc for PeakAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // A layout's size is at most `isize::MAX`.
        hold(layout.size().cast_signed());
        // SAFETY: the caller upholds `alloc`'s contract for `layout`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        hold(-layout.size().cast_signed());
        // SAFETY: `pointer` came from `System` through `alloc` with `layout`.
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: PeakAllocator = PeakAllocator;

/// The most this thread held, above what it held at the start, while `run` ran.
fn peak_of<T>(run: impl FnOnce() -> T) -> (T, usize) {
    let start = HELD.with(Cell::get);
    PEAK.with(|peak| peak.set(start));
    let result = run();
    let above = PEAK.with(Cell::get).saturating_sub(start);
    (result, usize::try_from(above).unwrap_or(0))
}

fn analyzed(mut bytes: &[u8], options: &Options) -> Result<Report, AnalyzeError> {
    analyze(&mut bytes, options)
}

/// A safetensors file of `count` one-byte tensors and `count` metadata entries.
fn many_safetensors(count: usize) -> Vec<u8> {
    let metadata: Vec<String> = (0..count).map(|i| format!(r#""m{i}":"v""#)).collect();
    let tensors: Vec<String> = (0..count)
        .map(|i| {
            let end = i + 1;
            format!(r#""t{i}":{{"dtype":"U8","shape":[1],"data_offsets":[{i},{end}]}}"#)
        })
        .collect();
    let header = format!(
        r#"{{"__metadata__":{{{}}},{}}}"#,
        metadata.join(","),
        tensors.join(",")
    );
    safetensors(&header, count)
}

/// A GGUF file of `count` empty tensors and `count` metadata entries.
fn many_gguf(count: usize) -> Vec<u8> {
    let mut file = gguf::Gguf::default();
    for index in 0..count {
        file =
            file.kv(&format!("m{index}"), gguf::text("v"))
                .tensor(&format!("t{index}"), &[0], 0, 0);
    }
    file.build()
}

fn samples() -> Vec<Vec<u8>> {
    let mut polyglot = safetensors_pickle(CALL_LEN_P0);
    polyglot.extend(zip_end_record());
    vec![
        gguf::two_tensors().build(),
        // Several findings and two reasons for incomplete coverage.
        gguf::two_tensors()
            .tensor("token_embd.weight", &[-1], 99, 7)
            .build(),
        many_safetensors(70),
        polyglot,
        b"\x80\x04K\x01.".to_vec(),
        b"\x1f\x8b\x08\x00".to_vec(),
    ]
}

#[test]
fn the_same_input_gives_the_same_report() {
    for bytes in samples() {
        let first = analyzed(&bytes, &Options::default()).expect("a report");
        let second = analyzed(&bytes, &Options::default()).expect("a report");
        assert_eq!(
            serde_json::to_string(&first).unwrap(),
            serde_json::to_string(&second).unwrap(),
            "{}",
            first.format
        );
    }
}

/// No verdict is earned before the pickle machine exists.
#[test]
fn every_verdict_is_unknown() {
    for bytes in samples() {
        let report = analyzed(&bytes, &Options::default()).expect("a report");
        assert_eq!(report.verdict, Verdict::Unknown, "{}", report.format);
    }
}

#[test]
fn rows_and_findings_are_bounded_and_totals_count_everything() {
    const COUNT: usize = 40;
    for bytes in [many_gguf(COUNT), many_safetensors(COUNT)] {
        for (offset, limit) in [(0, 0), (0, 7), (38, 7), (100, 7), (u64::MAX, usize::MAX)] {
            let options = Options {
                offset,
                limit,
                findings_limit: 3,
            };
            let report = analyzed(&bytes, &options).expect("a report");
            let shown = usize::try_from(offset)
                .map_or(0, |offset| COUNT.saturating_sub(offset))
                .min(limit);
            assert_eq!(report.tensors.total, COUNT as u64);
            assert_eq!(report.summary.tensors, COUNT as u64);
            assert_eq!(report.tensors.offset, offset);
            assert_eq!(report.tensors.items.len(), shown, "{offset} {limit}");
            assert_eq!(report.metadata.total, COUNT as u64);
            assert_eq!(report.metadata.items.len(), shown, "{offset} {limit}");
        }
    }

    // 40 repeats of one name: 39 findings of one id, three listed.
    let mut file = gguf::Gguf::default();
    for _ in 0..COUNT {
        file = file.tensor("same", &[0], 0, 0);
    }
    let options = Options {
        findings_limit: 3,
        ..Options::default()
    };
    let report = analyzed(&file.build(), &options).expect("a report");
    assert_eq!(report.findings.total, COUNT as u64 - 1);
    assert_eq!(report.findings.items.len(), 3);
}

/// The most the signature and the analysis of one of the damaged files may
/// hold at once. The files are under 1 KiB and the sweep peaks under 10 KiB,
/// while the damage declares lengths and counts far past this: nothing is
/// allocated for what a file only says.
const DAMAGED_PEAK_BYTES: usize = 256 * 1024;

/// Analyze one damaged file: no panic, little memory, and the signature and the
/// report agree.
fn check(bytes: &[u8]) {
    let options = Options {
        offset: 1,
        limit: 2,
        findings_limit: 2,
    };
    let ((claimed, report), peak) = peak_of(|| (sniff(bytes), analyzed(bytes, &options)));
    assert!(peak <= DAMAGED_PEAK_BYTES, "{peak} bytes for {bytes:02x?}");
    match report {
        Ok(report) => {
            if let Some(format) = claimed {
                assert_eq!(report.format, format.to_string());
            }
            assert!(report.tensors.items.len() <= 2);
            assert!(report.metadata.items.len() <= 2);
        }
        Err(AnalyzeError::NotAModel) => assert_eq!(claimed, None),
        Err(AnalyzeError::Io(error)) => panic!("a slice failed to read: {error}"),
    }
}

/// Every header byte changed, every header field made huge, every length cut.
#[test]
fn a_damaged_header_never_panics_or_allocates_much() {
    let gguf_header = gguf::two_tensors()
        .kv("general.alignment", gguf::Value::U32(32))
        .kv("tokenizer.ggml.tokens", gguf::texts(&["a", "b"]))
        .kv("tokenizer.chat_template", gguf::text("{{ x['__y'] }}"));
    let gguf_header_bytes = gguf_header.header().len();
    let header = concat!(
        r#"{"__metadata__":{"format":"pt"},"#,
        r#""a":{"dtype":"F32","shape":[2,1],"data_offsets":[0,8]},"#,
        r#""b":{"dtype":"BOOL","shape":[4],"data_offsets":[8,12]}}"#,
    );
    let files = [
        (gguf_header.build(), gguf_header_bytes),
        (safetensors(header, 12), 8 + header.len()),
    ];
    for (file, header_bytes) in files {
        check(&file);
        for at in 0..header_bytes {
            for value in [0x00, 0x01, 0x22, 0x39, 0x7d, 0x7f, 0x80, 0xff] {
                let mut damaged = file.clone();
                damaged[at] = value;
                check(&damaged);
            }
            let mut huge = file.clone();
            let end = huge.len().min(at + 8);
            huge[at..end].fill(0xff);
            check(&huge);
        }
        for length in 0..file.len() {
            check(&file[..length]);
        }
    }
}
