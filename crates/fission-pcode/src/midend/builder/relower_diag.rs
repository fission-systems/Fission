//! Diagnostic only (`FISSION_RELOWER_DIAG=1`): classify why
//! `lower_block_stmts` lowers a block that was already lowered for the same
//! function, i.e. why the lowered-block cache missed on a repeat.
//!
//! Each builder gets an id; a clone gets a fresh id that remembers its parent
//! and the call site that cloned it. On every cache miss one `[RELOWER]` line
//! is printed with a class:
//!
//! - `first`: the block was never lowered for this function before.
//! - `new_pass`: the earlier lowering happened in a previous
//!   `build_hir_pass_with_checkpoint` call (join-web rebuild, retry).
//! - `cleared`: same builder, its cache was cleared in between
//!   (`join_web` rebuild).
//! - `evicted`: same builder, same pass, no clear in between: the entry
//!   disappeared some other way.
//! - `fork_discarded`: the earlier lowering ran in a descendant clone of this
//!   builder; that clone's cache was thrown away.
//! - `parent_after_fork`: this builder is a descendant clone of the one that
//!   lowered it, and the lowering happened after the clone was made.
//! - `other_builder`: unrelated builders.

use std::cell::RefCell;
use std::collections::HashMap;

pub(crate) fn enabled() -> bool {
    use std::sync::OnceLock;
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("FISSION_RELOWER_DIAG").is_some())
}

struct BuilderInfo {
    parent: Option<u64>,
    origin: String,
    clears: u32,
}

struct LastLowering {
    pass: u64,
    builder: u64,
    clears: u32,
}

#[derive(Default)]
struct State {
    next_id: u64,
    pass: u64,
    builders: HashMap<u64, BuilderInfo>,
    last: HashMap<(String, usize), LastLowering>,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::default());
}

#[derive(Debug)]
pub(crate) struct DiagId(u64);

impl Default for DiagId {
    fn default() -> Self {
        DiagId(register(None))
    }
}

impl Clone for DiagId {
    fn clone(&self) -> Self {
        DiagId(register(Some(self.0)))
    }
}

fn register(parent: Option<u64>) -> u64 {
    if !enabled() {
        return 0;
    }
    let origin = if parent.is_some() {
        frames_after("relower_diag", 3)
    } else {
        "root".to_string()
    };
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        s.next_id += 1;
        let id = s.next_id;
        s.builders.insert(
            id,
            BuilderInfo {
                parent,
                origin,
                clears: 0,
            },
        );
        id
    })
}

/// Symbols of the `n` fission frames that follow the last frame whose name
/// contains `anchor`, innermost first, hashes stripped.
fn frames_after(anchor: &str, n: usize) -> String {
    let bt = std::backtrace::Backtrace::force_capture().to_string();
    let syms: Vec<String> = bt
        .lines()
        .filter_map(|l| {
            let l = l.trim_start();
            let (idx, rest) = l.split_once(": ")?;
            idx.chars().all(|c| c.is_ascii_digit()).then(|| {
                match rest.rfind("::h") {
                    Some(p) if rest.len() - p == 19 => rest[..p].to_string(),
                    _ => rest.to_string(),
                }
            })
        })
        .collect();
    let last_anchor = syms.iter().rposition(|s| s.contains(anchor));
    let start = last_anchor.map_or(0, |i| i + 1);
    syms[start..]
        .iter()
        .filter(|s| s.contains("fission_pcode") && !s.contains("core::clone"))
        .take(n)
        .map(|s| s.replace("fission_pcode::midend::", ""))
        .collect::<Vec<_>>()
        .join(" <- ")
}

pub(crate) fn enter_pass() {
    if enabled() {
        STATE.with(|s| s.borrow_mut().pass += 1);
    }
}

pub(crate) fn note_clear(id: &DiagId) {
    if enabled() {
        STATE.with(|s| {
            if let Some(b) = s.borrow_mut().builders.get_mut(&id.0) {
                b.clears += 1;
            }
        });
    }
}

fn is_descendant(builders: &HashMap<u64, BuilderInfo>, mut node: u64, ancestor: u64) -> bool {
    while let Some(p) = builders.get(&node).and_then(|b| b.parent) {
        if p == ancestor {
            return true;
        }
        node = p;
    }
    false
}

pub(crate) fn note_miss(id: &DiagId, function: &str, block: usize) {
    if !enabled() {
        return;
    }
    let caller = frames_after("note_miss", 4);
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        let s = &mut *s;
        let key = (function.to_string(), block);
        let cur_clears = s.builders.get(&id.0).map_or(0, |b| b.clears);
        let cur_origin = s
            .builders
            .get(&id.0)
            .map_or("?".to_string(), |b| b.origin.clone());
        let (class, prev_origin) = match s.last.get(&key) {
            None => ("first", String::new()),
            Some(prev) => {
                let prev_origin = s
                    .builders
                    .get(&prev.builder)
                    .map_or("?".to_string(), |b| b.origin.clone());
                let class = if prev.pass != s.pass {
                    "new_pass"
                } else if prev.builder == id.0 {
                    if prev.clears != cur_clears {
                        "cleared"
                    } else {
                        "evicted"
                    }
                } else if is_descendant(&s.builders, prev.builder, id.0) {
                    "fork_discarded"
                } else if is_descendant(&s.builders, id.0, prev.builder) {
                    "parent_after_fork"
                } else {
                    "other_builder"
                };
                (class, prev_origin)
            }
        };
        eprintln!(
            "[RELOWER] class={class} fn={function} blk={block} builder={} origin={cur_origin} prev_origin={prev_origin} caller={caller}",
            id.0
        );
        s.last.insert(
            key,
            LastLowering {
                pass: s.pass,
                builder: id.0,
                clears: cur_clears,
            },
        );
    });
}
