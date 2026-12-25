//! Whether the functions a walk calls return, found by asking.
//!
//! Most functions show it early: some path from the entry reaches a return, or
//! something the walk cannot explain, across calls that return themselves. Such
//! a function may return whatever is learnt of the others, so its reading stops
//! there, and what else it calls is never asked about. Only the functions no
//! such path is found in are walked whole.

use std::collections::{BTreeMap, BTreeSet};

use rayon::prelude::*;
use rustc_hash::FxHashMap;

use super::super::ranges::is_in_executable_ranges;
use super::super::targets::is_target_no_return;
use super::{Callees, LoadedBinary, Walk, WalkContext, Walker, walk_extent};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// It returns, or may, whatever the others do.
    Returns,
    /// What is known before any walk says that it does not.
    NamedNoReturn,
    /// No path shows yet that it may return.
    Unshown,
}

/// What is known of the call targets asked about so far. It depends on which
/// those are and not on the order they were asked in.
pub(super) struct Verdicts<'a> {
    cx: &'a WalkContext<'a>,
    /// The starts that can be walked, sorted. A call to any other target
    /// returns, unless it is named.
    functions: &'a [u64],
    known: FxHashMap<u64, Verdict>,
    /// The first walk of each [`Verdict::Unshown`] function, in which every
    /// call returns.
    unshown: BTreeMap<u64, Walk>,
    no_return: BTreeSet<u64>,
}

impl<'a> Verdicts<'a> {
    pub(super) fn new(cx: &'a WalkContext<'a>, functions: &'a [u64]) -> Self {
        Self {
            cx,
            functions,
            known: FxHashMap::default(),
            unshown: BTreeMap::new(),
            no_return: BTreeSet::new(),
        }
    }

    /// The targets asked about that do not return.
    pub(super) fn no_return(&self) -> &BTreeSet<u64> {
        &self.no_return
    }

    /// How many targets were asked about.
    pub(super) fn len(&self) -> usize {
        self.known.len()
    }

    /// Settle whether each of `targets` returns.
    pub(super) fn ask(&mut self, targets: impl IntoIterator<Item = u64>) {
        let mut unread = self.probe(targets.into_iter().collect());
        if unread.is_empty() {
            return;
        }
        // Whether one of these returns can hang on any function its walk may
        // reach a call to.
        while !unread.is_empty() {
            let walks: Vec<(u64, Walk)> = unread
                .par_iter()
                .map(|&entry| (entry, walk_extent(self.cx, entry, &BTreeSet::new(), None)))
                .collect();
            let calls = walks
                .iter()
                .flat_map(|(_, walk)| walk.calls.iter().copied())
                .collect();
            self.unshown.extend(walks);
            unread = self.probe(calls);
        }
        self.learn();
    }

    /// Read each of `targets` not asked about yet until some path shows that it
    /// may return, and so the functions the paths call. Returns those no path
    /// shows it of.
    fn probe(&mut self, targets: Vec<u64>) -> Vec<u64> {
        let mut unasked = targets;
        // Those whose paths all stop at calls, and who waits for each callee.
        let mut stopped: BTreeMap<u64, Walker<'a>> = BTreeMap::new();
        let mut waiting: FxHashMap<u64, Vec<u64>> = FxHashMap::default();
        let mut ready: Vec<Walker<'a>> = Vec::new();
        loop {
            unasked.sort_unstable();
            unasked.dedup();
            unasked.retain(|target| !self.known.contains_key(target));
            let named: Vec<bool> = unasked
                .par_iter()
                .map(|&target| named_no_return(self.cx, target))
                .collect();
            let mut returning = Vec::new();
            for (target, named) in unasked.drain(..).zip(named) {
                let verdict = if named {
                    self.no_return.insert(target);
                    Verdict::NamedNoReturn
                } else if self.functions.binary_search(&target).is_ok() {
                    let awaited = Callees::Awaited(Vec::new());
                    ready.push(Walker::new(self.cx, target, awaited, None));
                    Verdict::Unshown
                } else {
                    returning.push(target);
                    Verdict::Returns
                };
                self.known.insert(target, verdict);
            }

            ready.par_iter_mut().for_each(Walker::read_until_return);
            for walker in ready.drain(..) {
                if walker.shows_return() {
                    self.known.insert(walker.entry, Verdict::Returns);
                    returning.push(walker.entry);
                    continue;
                }
                for callee in walker.awaited() {
                    match self.known.get(&callee) {
                        None => unasked.push(callee),
                        Some(Verdict::Returns) => returning.push(callee),
                        Some(_) => {}
                    }
                    waiting.entry(callee).or_default().push(walker.entry);
                }
                stopped.insert(walker.entry, walker);
            }

            for callee in returning {
                for caller in waiting.remove(&callee).unwrap_or_default() {
                    // One that waits for several of them goes on once, with all
                    // of those that return.
                    if let Some(mut walker) = stopped.remove(&caller) {
                        walker.go_on_past(|callee| {
                            self.known.get(&callee) == Some(&Verdict::Returns)
                        });
                        ready.push(walker);
                    }
                }
            }
            if ready.is_empty() && unasked.is_empty() {
                return stopped.into_keys().collect();
            }
        }
    }

    /// Learn which of the functions not shown to return never do: one whose
    /// walk finds no way back does not, so whoever calls it is walked again,
    /// until nothing more is learnt.
    ///
    /// A verdict stands: a later walk reads no more than the one that gave it,
    /// so a return that one did not find is not there. The later extent may
    /// still be open, when what it no longer reads was what explained a path.
    /// What a round learns thus decides the next, and all of them start
    /// together.
    fn learn(&mut self) {
        let mut callers: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        for (&entry, walk) in &self.unshown {
            for &target in &walk.calls {
                callers.entry(target).or_default().push(entry);
            }
        }
        // The names are known only after the first round.
        let mut learnt: Vec<u64> = self
            .unshown
            .iter()
            .filter(|(_, walk)| !walk.may_return)
            .map(|(&entry, _)| entry)
            .collect();
        self.no_return
            .retain(|target| self.known.get(target) == Some(&Verdict::NamedNoReturn));
        let mut affected: BTreeSet<u64> = self
            .no_return
            .iter()
            .filter_map(|target| callers.get(target))
            .flatten()
            .copied()
            .collect();
        loop {
            learnt.retain(|&entry| self.no_return.insert(entry));
            affected.extend(
                learnt
                    .iter()
                    .filter_map(|target| callers.get(target))
                    .flatten(),
            );
            if affected.is_empty() {
                return;
            }
            let pending: Vec<u64> = std::mem::take(&mut affected).into_iter().collect();
            learnt = pending
                .into_par_iter()
                .filter(|&entry| !walk_extent(self.cx, entry, &self.no_return, None).may_return)
                .collect();
        }
    }
}

impl Walker<'_> {
    /// Whether a path read so far shows that the function may return. A jump
    /// nothing explains may be a tail call or lead to a return.
    fn shows_return(&self) -> bool {
        self.may_return || !self.unexplained_jumps.is_empty() || self.open.is_some()
    }

    /// Read on until some path shows that the function may return, or each
    /// stops at a call.
    fn read_until_return(&mut self) {
        while !self.shows_return()
            && let Some(start) = self.pending.pop()
        {
            self.follow(start);
        }
    }

    /// The callees the stopped paths wait for.
    fn awaited(&self) -> BTreeSet<u64> {
        match &self.callees {
            Callees::Awaited(awaited) => awaited.iter().map(|&(callee, _)| callee).collect(),
            Callees::Known(_) => BTreeSet::new(),
        }
    }

    /// Go on past the calls that stopped a path and return, as `returns` says.
    fn go_on_past(&mut self, returns: impl Fn(u64) -> bool) {
        let Callees::Awaited(awaited) = &mut self.callees else {
            return;
        };
        let past: Vec<Option<u64>> = awaited
            .extract_if(.., |(callee, _)| returns(*callee))
            .map(|(_, resume)| resume)
            .collect();
        for resume in past {
            match resume {
                Some(next) => {
                    let resume = self.past_padding(next).unwrap_or(next);
                    self.pending.push(resume);
                }
                None => self.may_return = true,
            }
        }
    }
}

/// Whether what is known before any walk says `target` does not return: a
/// function or import slot so named, or a thunk into such an import.
fn named_no_return(cx: &WalkContext<'_>, target: u64) -> bool {
    if is_in_executable_ranges(target, cx.executable_ranges) {
        cx.decodes
            .is_no_return_target(cx.binary, cx.frontend, target)
    } else {
        // Outside executable code only what the loader declares an import is
        // named: naming another address reads what a data slot holds now, and
        // the program may write another pointer there.
        declares_import(cx.binary, target) && is_target_no_return(cx.binary, target)
    }
}

/// Whether the loader declares `address` an import: a slot it fills with an
/// imported address, or the stand-in it gives an external symbol of a
/// relocatable object.
fn declares_import(binary: &LoadedBinary, address: u64) -> bool {
    binary.iat_symbols.contains_key(&address)
        || binary
            .function_at_exact(address)
            .is_some_and(|function| function.is_import)
}
