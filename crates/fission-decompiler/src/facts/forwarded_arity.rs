use super::*;
use crate::{
    ArgumentTransfer, CallTargetProvenance, CallTargetRef, EntryRegisterParamUse, RegisterNamer,
    infer_entry_register_param_use,
};
use fission_loader::loader::LoadedBinary;
use fission_signatures::{
    SIGNATURE_RESOURCES, is_known_variadic_runtime_symbol, symbol_for_win_api_database_lookup,
};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

/// How many integer argument registers a function is proven to consume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ConsumedArgumentArity {
    /// Exactly this many: every slot below it is read by the body or by a
    /// receiver the body hands it to, and no slot above it can be.
    Exact(usize),
    /// At least `min`: a slot at or above it reaches a receiver whose own
    /// count is unknown, so it may be consumed there.
    AtLeast { min: usize },
}

impl ConsumedArgumentArity {
    const UNKNOWN: Self = Self::AtLeast { min: 0 };

    /// Slots below this are consumed for certain.
    fn proven(self) -> usize {
        match self {
            Self::Exact(n) | Self::AtLeast { min: n } => n,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct ArityResolution {
    pub(super) arity: ConsumedArgumentArity,
    /// Callee bodies the answer read, counting the deepest chain: this body
    /// plus the tallest receiver below it.
    height: usize,
    /// The answer met a cycle or the depth limit, so it depends on where it
    /// was asked from and is not a fact about the callee alone.
    path_dependent: bool,
}

/// Bodies a forwarding chain is followed through before its receivers count
/// as unknown.
pub(super) const FORWARDED_ARITY_DEPTH_LIMIT: usize = 8;
pub(super) const FORWARDED_ARITY_CACHE_CAPACITY: usize = 8192;

/// Body-derived arities that are facts about the callee alone (see
/// [`ArityResolution::path_dependent`]), with the height their answer used:
/// an entry answers a query `depth` deep when `depth + height` stays within
/// [`FORWARDED_ARITY_DEPTH_LIMIT`], which is exactly when computing it afresh
/// would have read the same bodies.
pub(super) static FORWARDED_ARITY_CACHE: LazyLock<
    Mutex<fission_util::lru::LruCache<(String, u64), (ConsumedArgumentArity, usize)>>,
> = LazyLock::new(|| {
    Mutex::new(fission_util::lru::LruCache::new(
        std::num::NonZeroUsize::new(FORWARDED_ARITY_CACHE_CAPACITY).expect("non-zero capacity"),
    ))
});

pub(super) fn lock_forwarded_arity_cache() -> std::sync::MutexGuard<
    'static,
    fission_util::lru::LruCache<(String, u64), (ConsumedArgumentArity, usize)>,
> {
    FORWARDED_ARITY_CACHE.lock().unwrap_or_else(|poisoned| {
        let mut guard = poisoned.into_inner();
        guard.clear();
        FORWARDED_ARITY_CACHE.clear_poison();
        guard
    })
}

/// `FISSION_PREVIEW_DIAG`: why a forwarded slot's receiver could not be
/// counted. `opaque` names the body that made the opaque transfer.
pub(super) fn trace_forwarded_arity(address: u64, reason: &str) {
    static ENABLED: LazyLock<bool> =
        LazyLock::new(|| std::env::var_os("FISSION_PREVIEW_DIAG").is_some());
    if *ENABLED {
        eprintln!("[CALLEE-ARITY-DIAG] receiver=0x{address:x} unknown={reason}");
    }
}

/// Whether a `CALLOTHER` reads the argument registers without naming them:
/// a supervisor call. A userop the language table does not name could be
/// one, so it counts.
pub(super) fn callother_reads_argument_registers(
    op: &fission_pcode::PcodeOp,
    userops: &std::collections::HashMap<u32, String>,
) -> bool {
    let Some(index) = op.inputs.first().and_then(|input| {
        if !input.is_constant {
            None
        } else if input.offset != 0 {
            Some(input.offset)
        } else {
            u64::try_from(input.constant_val).ok()
        }
    }) else {
        return true;
    };
    u32::try_from(index)
        .ok()
        .and_then(|index| userops.get(&index))
        .is_none_or(|name| fission_sleigh::runtime::is_supervisor_call_userop(name))
}

/// Callee parameter counts, bottom-up over the call graph.
///
/// A body's own reads prove a lower bound. An argument register it hands on
/// untouched -- to a call, a tail jump, or the kernel -- is a parameter
/// exactly when the receiver consumes that slot, so the receiver is asked in
/// turn: by its declaration when it has one (user signature, DWARF, an
/// import's library prototype), otherwise by the same analysis of its own
/// body. Ghidra's parameter ID answers the same question in the same
/// bottom-up order. A receiver that exists but cannot be counted (a
/// supervisor call, a non-function target, a cycle, the depth limit, a failed
/// or truncated decode) leaves the slot possibly consumed, and the count only
/// a lower bound. A call through a pointer is the exception: there is no
/// receiver to ask, and the body is assumed to stage what it passes (see
/// [`ArgumentTransfer::Indirect`] in `body_arity`).
pub(super) struct ForwardedArityResolver<'a> {
    pub(super) receivers: &'a dyn ReceiverFacts,
    /// Bodies being resolved, outermost first.
    pub(super) stack: Vec<u64>,
}

/// What the resolver may ask about a receiver.
pub(super) trait ReceiverFacts {
    /// Names the program the addresses belong to, for the cache.
    fn program_key(&self) -> &str;
    /// The receiver's arity from its declaration, or `None` to read its body.
    fn declared_arity(&self, target: u64) -> Option<ConsumedArgumentArity>;
    /// The receiver body's register use: `Ok(None)` when the decode stopped
    /// short of the whole body, `Err(())` when it failed.
    fn body_use(&self, target: u64) -> Result<Option<EntryRegisterParamUse>, ()>;
    /// Where a loader-proven thunk at `target` jumps.
    fn thunk_target(&self, _target: u64) -> Option<u64> {
        None
    }
}

pub(super) struct BinaryReceiverFacts<'a> {
    pub(super) binary: &'a LoadedBinary,
    pub(super) call_target_refs: &'a HashMap<u64, CallTargetRef>,
    pub(super) register_namer: &'a RegisterNamer,
    pub(super) incoming_stack_argument_base: Option<i64>,
    /// The language's `CALLOTHER` names, to tell a supervisor call from the
    /// rest.
    pub(super) userops: Arc<std::collections::HashMap<u32, String>>,
}

impl ForwardedArityResolver<'_> {
    /// The arity of a body whose register use is `body_use`; the body itself
    /// must already be on [`Self::stack`].
    pub(super) fn body_arity(&mut self, body_use: &EntryRegisterParamUse) -> ArityResolution {
        let read = body_use.read_arity.unwrap_or(0);
        let mut proven = read;
        let mut unknown_highest: Option<usize> = None;
        let mut height = 0;
        let mut path_dependent = false;
        // Every receiver of a slot the body does not read is asked, whatever
        // the others answer, so what is asked -- and so what is cached --
        // does not depend on the order of the answers.
        for site in &body_use.forwarded {
            let Some(&highest) = site.slots.last() else {
                continue;
            };
            if highest < read {
                continue;
            }
            let receiver = match site.transfer {
                ArgumentTransfer::Direct(target) => {
                    let resolution = self.transfer_arity(target);
                    height = height.max(resolution.height);
                    path_dependent |= resolution.path_dependent;
                    resolution.arity
                }
                // A call through a pointer has no receiver to ask. A register
                // left untouched there is the caller's own argument passed
                // through, or a stale value the pointer's target ignores, and
                // nothing in the binary tells them apart. Like Ghidra's
                // parameter ID, assume the body staged everything it passes:
                // counting every live register as a possible argument made
                // `__fwritex(s, l, f)` -- which calls `f->write(f, s, l)` with
                // `rcx` untouched -- a lower bound, and every ancestor that
                // leaves `rcx` alone with it. This is the one place the count
                // can still be short: `f(a, b) { a->op(a, b); }` reads `b`
                // only through the pointer.
                ArgumentTransfer::Indirect => ConsumedArgumentArity::Exact(0),
                ArgumentTransfer::Opaque => {
                    trace_forwarded_arity(self.stack.last().copied().unwrap_or(0), "opaque");
                    ConsumedArgumentArity::UNKNOWN
                }
            };
            let consumed = receiver.proven();
            if let Some(&slot) = site.slots.iter().rev().find(|&&slot| slot < consumed) {
                proven = proven.max(slot + 1);
            }
            if matches!(receiver, ConsumedArgumentArity::AtLeast { .. }) && highest >= consumed {
                unknown_highest = Some(unknown_highest.map_or(highest, |h| h.max(highest)));
            }
        }
        // A body that also reads stack arguments takes more than any register
        // count says, and an exact count would tell its call sites to pass
        // nothing on the stack.
        let arity = match unknown_highest {
            Some(highest) if highest >= proven => ConsumedArgumentArity::AtLeast { min: proven },
            _ if body_use.reads_stack_arguments => ConsumedArgumentArity::AtLeast { min: proven },
            _ => ConsumedArgumentArity::Exact(proven),
        };
        ArityResolution {
            arity,
            height,
            path_dependent,
        }
    }

    /// The arity of whatever a transfer to `target` reaches.
    fn transfer_arity(&mut self, target: u64) -> ArityResolution {
        let leaf = |arity, path_dependent| ArityResolution {
            arity,
            height: 0,
            path_dependent,
        };
        // A declaration answers wherever it is asked from, a recursive call
        // included; only a body has to be read, and only a body can recur.
        if let Some(arity) = self.receivers.declared_arity(target) {
            return leaf(arity, false);
        }
        // A loader-proven thunk hands every register on to its target.
        if let Some(thunk_target) = self.receivers.thunk_target(target)
            && thunk_target != target
            && !self.stack.contains(&target)
        {
            self.stack.push(target);
            let mut resolution = self.transfer_arity(thunk_target);
            self.stack.pop();
            // The thunk held a level of the stack: an answer cached above it
            // must account for that level.
            resolution.height += 1;
            return resolution;
        }
        if self.stack.contains(&target) {
            trace_forwarded_arity(target, "cycle");
            return leaf(ConsumedArgumentArity::UNKNOWN, true);
        }
        let depth = self.stack.len();
        let key = (self.receivers.program_key().to_string(), target);
        if let Some(&(arity, height)) = lock_forwarded_arity_cache().get(&key)
            && depth + height <= FORWARDED_ARITY_DEPTH_LIMIT
        {
            return ArityResolution {
                arity,
                height,
                path_dependent: false,
            };
        }
        if depth >= FORWARDED_ARITY_DEPTH_LIMIT {
            trace_forwarded_arity(target, "depth-limit");
            return leaf(ConsumedArgumentArity::UNKNOWN, true);
        }
        let mut resolution = match self.receivers.body_use(target) {
            // A failed decode may be a spent work budget, not a property of
            // the callee.
            Err(()) => {
                trace_forwarded_arity(target, "decode-failed");
                return leaf(ConsumedArgumentArity::UNKNOWN, true);
            }
            // A truncated body may read any slot past where it stops.
            Ok(None) => {
                trace_forwarded_arity(target, "truncated-decode");
                leaf(ConsumedArgumentArity::UNKNOWN, false)
            }
            Ok(Some(body_use)) => {
                self.stack.push(target);
                let resolution = self.body_arity(&body_use);
                self.stack.pop();
                resolution
            }
        };
        resolution.height += 1;
        if !resolution.path_dependent {
            lock_forwarded_arity_cache().put(key, (resolution.arity, resolution.height));
        }
        resolution
    }
}

impl ReceiverFacts for BinaryReceiverFacts<'_> {
    fn program_key(&self) -> &str {
        &self.binary.hash
    }

    fn thunk_target(&self, target: u64) -> Option<u64> {
        self.binary.function_at_exact(target)?.thunk_target
    }

    fn body_use(&self, target: u64) -> Result<Option<EntryRegisterParamUse>, ()> {
        let decoded = decode_direct_callee_cached(self.binary, target, &format!("sub_{target:x}"))
            .ok_or(())?;
        Ok(
            (decoded.complete_decode || decoded.lifted_every_path).then(|| {
                infer_entry_register_param_use(
                    &decoded.pcode,
                    self.register_namer,
                    &|op| callother_reads_argument_registers(op, &self.userops),
                    self.incoming_stack_argument_base,
                )
            }),
        )
    }

    fn declared_arity(&self, target: u64) -> Option<ConsumedArgumentArity> {
        let binary = self.binary;
        if let Some(signature) = binary.user_signatures.get(&target) {
            return Some(ConsumedArgumentArity::Exact(signature.param_types.len()));
        }
        if let Some(debug) = binary.dwarf_functions.get(&target) {
            let arity = debug.params.len();
            if debug.variadic {
                return Some(ConsumedArgumentArity::AtLeast { min: arity });
            }
            // A non-void function with no formals may be an unprototyped
            // declaration; `build_nir_call_prototype_summaries` skips it too.
            let returns_void = debug
                .return_type
                .as_deref()
                .is_some_and(|name| name.trim().eq_ignore_ascii_case("void"));
            if returns_void || arity > 0 {
                return Some(ConsumedArgumentArity::Exact(arity));
            }
        }
        let function = binary.function_at_exact(target);
        let import_symbol = self
            .call_target_refs
            .get(&target)
            .filter(|target_ref| target_ref.provenance == CallTargetProvenance::Import)
            .map(|target_ref| target_ref.symbol.as_str())
            .or_else(|| {
                function
                    .filter(|function| function.is_import)
                    .map(|function| function.name.as_str())
            });
        if let Some(symbol) = import_symbol {
            let signature = SIGNATURE_RESOURCES
                .api_signature_for_bitness(symbol, binary.is_64bit)
                .or_else(|| {
                    symbol_for_win_api_database_lookup(symbol).and_then(|name| {
                        SIGNATURE_RESOURCES.api_signature_for_bitness(name, binary.is_64bit)
                    })
                });
            return Some(match signature {
                Some(signature)
                    if !signature.is_variadic && !is_known_variadic_runtime_symbol(symbol) =>
                {
                    ConsumedArgumentArity::Exact(signature.params.len())
                }
                Some(signature) => ConsumedArgumentArity::AtLeast {
                    min: signature.params.len(),
                },
                None => {
                    trace_forwarded_arity(target, "import-without-prototype");
                    ConsumedArgumentArity::UNKNOWN
                }
            });
        }
        // Not a function this binary has a body for: a jump into the middle
        // of one, or into a split-off cold block.
        function.is_none().then(|| {
            trace_forwarded_arity(target, "not-a-function");
            ConsumedArgumentArity::UNKNOWN
        })
    }
}
