//! LOCAL ONLY (not committed): allocations per decoded instruction.
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
struct Counting;
static ALLOCS: AtomicUsize = AtomicUsize::new(0);
static BYTES: AtomicUsize = AtomicUsize::new(0);
// SAFETY: every method forwards its arguments unchanged to `System` and returns its result. The
// extra work is `sample`, which may allocate (a backtrace) but is kept from re-entering itself by
// the thread-local `IN` flag; it never unwinds.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let k = ALLOCS.fetch_add(1, Ordering::Relaxed);
        sample(k);
        BYTES.fetch_add(l.size(), Ordering::Relaxed);
        // SAFETY: `layout` is the caller's, passed on unchanged. `GlobalAlloc::alloc`'s caller
        // already guarantees the non-zero size that `System.alloc` requires.
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: `ptr` and `layout` are the pair the caller got from this allocator, which only
        // forwards to `System`, so they are valid for `System.dealloc`.
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        let k = ALLOCS.fetch_add(1, Ordering::Relaxed);
        sample(k);
        BYTES.fetch_add(n, Ordering::Relaxed);
        // SAFETY: `ptr`, `layout` and `new_size` are the caller's, passed on unchanged: `ptr` came
        // from this allocator (that is, from `System`) with `layout`, and `GlobalAlloc::realloc`'s
        // caller guarantees `new_size` is non-zero and does not overflow when rounded up to
        // `layout`'s alignment.
        unsafe { System.realloc(p, l, n) }
    }
}
static TRACE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
thread_local! { static IN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; static BT: std::cell::RefCell<Vec<std::backtrace::Backtrace>> = const { std::cell::RefCell::new(Vec::new()) }; }
fn sample(k: usize) {
    if !TRACE.load(Ordering::Relaxed) || k % 997 != 0 {
        return;
    }
    IN.with(|f| {
        if f.get() {
            return;
        }
        f.set(true);
        let b = std::backtrace::Backtrace::force_capture();
        BT.with(|v| v.borrow_mut().push(b));
        f.set(false);
    });
}
#[global_allocator]
static A: Counting = Counting;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let binary = LoadedBinary::from_file(&args[1]).unwrap();
    let frontend = RuntimeSleighFrontend::new_for_load_spec(binary.load_spec().unwrap()).unwrap();
    let step = if binary.arch_spec.to_lowercase().contains("arm") {
        2
    } else {
        1
    };
    let secs: Vec<(u64, &[u8])> = binary
        .sections
        .iter()
        .filter(|s| s.is_executable && s.file_size > 0)
        .filter_map(|s| {
            let start = s.file_offset as usize;
            let end = start + s.file_size.min(s.virtual_size) as usize;
            Some((s.virtual_address, binary.data.as_slice().get(start..end)?))
        })
        .collect();
    let only = args.get(2).cloned();
    if only.is_some() {
        TRACE.store(true, Ordering::Relaxed);
    }
    for path in ["nopc", "lift"] {
        if only.as_deref().is_some_and(|o| o != path) {
            continue;
        }
        // warm
        let _ = frontend.decode_single_no_pcode(&[0x90], 0x1000, None);
        let (a0, b0) = (
            ALLOCS.load(Ordering::Relaxed),
            BYTES.load(Ordering::Relaxed),
        );
        let mut n = 0usize;
        for &(base, bytes) in &secs {
            let mut off = 0;
            while off < bytes.len() {
                let addr = base + off as u64;
                let len = if path == "nopc" {
                    frontend
                        .decode_single_no_pcode(&bytes[off..], addr, None)
                        .ok()
                        .map(|i| i.length)
                } else {
                    frontend
                        .decode_instruction_and_lift_with_context_override(
                            &bytes[off..],
                            addr,
                            None,
                        )
                        .ok()
                        .map(|r| r.0.length)
                };
                match len {
                    Some(l) if l > 0 => {
                        n += 1;
                        off += l;
                    }
                    _ => off += step,
                }
            }
        }
        let (a, b) = (
            ALLOCS.load(Ordering::Relaxed) - a0,
            BYTES.load(Ordering::Relaxed) - b0,
        );
        println!(
            "{path}: {n} insns, {:.2} allocs/insn, {:.0} bytes/insn",
            a as f64 / n as f64,
            b as f64 / n as f64
        );
    }
    TRACE.store(false, Ordering::Relaxed);
    let traces = BT.with(|v| std::mem::take(&mut *v.borrow_mut()));
    let mut out = String::new();
    for t in &traces {
        out.push_str(&format!("{t}\n=====\n"));
    }
    if only.is_some() {
        std::fs::write(args[3].clone(), out).unwrap();
    }
}
