//! One binding per frequent instruction encoding, shared by every decode of it.
//!
//! A root bind (constructor selection, then the operand walk) is a function of
//! the context register it starts in, of the bytes it reads and, for some
//! instructions, of the address. The byte window records how far a bind read
//! (`RuntimeInstructionContext::read_byte` and `read_slice` are its only
//! accessors), and `binding_address_use` witnesses whether it read the
//! address. So a bind that read no address and stayed inside its window is the
//! bind of every window that starts with the same bytes in the same context,
//! at any address its checked offsets fit under. Such a binding is kept here,
//! keyed by its context and the bytes it read, and handed to later decodes
//! instead of being made again.
//!
//! Only the binding is shared. What a decode derives from it at an address
//! (flow targets, context commits, p-code, the printed operands) is derived
//! per decode as before.
//!
//! The keys of one context are prefix-free: a window that starts with a kept
//! key binds by reading exactly that key, so no longer key that starts with it
//! is ever made. A lookup has at most one match.
//!
//! Nothing kept is ever replaced or removed while its frontend lives, so a
//! decode borrows a kept binding instead of counting a reference to it, and
//! readers take no lock. What bounds the memory is what gets in: a binding is
//! kept the second time its key is bound (most encodings of a program occur
//! once), and only while the process-wide payload stays under a limit.
use super::*;
use rustc_hash::FxHasher;
use std::cell::Cell;
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

/// Slots for kept bindings: a power of two.
const SLOTS: usize = 1 << 14;
/// Slots a key may land in, counted from its own.
const PROBES: usize = 4;
/// Length sets, one per context and first byte up to hash collisions: a
/// power of two.
const FAMILIES: usize = 1 << 10;
/// Fingerprints of keys bound once: a power of two.
const SIGHTINGS: usize = 1 << 14;
/// Longest byte prefix kept as a key; also the width of a length set.
const KEY_LIMIT: usize = 32;
/// Largest payload of one kept binding.
const ENTRY_LIMIT: usize = 64 * 1024;
/// Payload all frontends of the process keep together.
const PAYLOAD_LIMIT: usize = 32 * 1024 * 1024;

/// Payload kept by every frontend of the process.
static KEPT_PAYLOAD: AtomicUsize = AtomicUsize::new(0);

struct Kept {
    hash: u64,
    context_register: ContextWords,
    context_known_mask: ContextWords,
    bytes: Box<[u8]>,
    max_checked_offset: u64,
    state: RuntimeConstructState,
}

/// The bindings one compiled frontend's decodes share.
pub(crate) struct RootBindings {
    /// Open addressing by key hash. A slot is written once.
    kept: Box<[OnceLock<Box<Kept>>]>,
    /// Key lengths kept for a context and a first byte, bit `n - 1` for `n`
    /// bytes. Only a hint for what to look up: two families that share a set
    /// cost lookups that find nothing.
    lengths: Box<[AtomicU32]>,
    /// The hash of the last key bound without being kept, per fingerprint
    /// slot: a key found here is being bound a second time.
    sightings: Box<[AtomicU64]>,
    /// This frontend's part of [`KEPT_PAYLOAD`].
    payload: AtomicUsize,
    /// The most this frontend keeps: [`PAYLOAD_LIMIT`] outside tests.
    payload_limit: usize,
    #[cfg(test)]
    shared: AtomicUsize,
}

impl Default for RootBindings {
    fn default() -> Self {
        Self::with_payload_limit(PAYLOAD_LIMIT)
    }
}

impl Drop for RootBindings {
    fn drop(&mut self) {
        KEPT_PAYLOAD.fetch_sub(*self.payload.get_mut(), Ordering::Relaxed);
    }
}

/// A root binding a decode works from: its own, or one its frontend keeps.
pub(super) enum RootBinding<'c> {
    Owned(RuntimeConstructState),
    Kept(&'c RuntimeConstructState),
}

impl std::ops::Deref for RootBinding<'_> {
    type Target = RuntimeConstructState;
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Owned(state) => state,
            Self::Kept(state) => state,
        }
    }
}

fn context_hash(register: &ContextWords, known: &ContextWords) -> u64 {
    let mut hasher = FxHasher::default();
    register.hash(&mut hasher);
    known.hash(&mut hasher);
    hasher.finish()
}

fn key_hash(context: u64, key: &[u8]) -> u64 {
    let mut hasher = FxHasher::default();
    hasher.write_u64(context);
    key.hash(&mut hasher);
    hasher.finish()
}

/// The top `bits` bits of a multiplicative mix of `hash`.
fn mixed(hash: u64, multiplier: u64, bits: u32) -> usize {
    (hash.wrapping_mul(multiplier) >> (u64::BITS - bits)) as usize
}

fn family_slot(context: u64, first: u8) -> usize {
    mixed(
        context ^ u64::from(first),
        0x9e37_79b9_7f4a_7c15,
        FAMILIES.trailing_zeros(),
    )
}

fn kept_slot(hash: u64) -> usize {
    mixed(hash, 0xd6e8_feb8_6659_fd93, SLOTS.trailing_zeros())
}

fn sighting_slot(hash: u64) -> usize {
    mixed(hash, 0xa076_1d64_78bd_642f, SIGHTINGS.trailing_zeros())
}

impl Kept {
    fn is(&self, hash: u64, register: &ContextWords, known: &ContextWords, key: &[u8]) -> bool {
        self.hash == hash
            && self.bytes.as_ref() == key
            && self.context_register == *register
            && self.context_known_mask == *known
    }
}

impl RootBindings {
    fn with_payload_limit(payload_limit: usize) -> Self {
        Self {
            kept: (0..SLOTS).map(|_| OnceLock::new()).collect(),
            lengths: (0..FAMILIES).map(|_| AtomicU32::new(0)).collect(),
            sightings: (0..SIGHTINGS).map(|_| AtomicU64::new(0)).collect(),
            payload: AtomicUsize::new(0),
            payload_limit,
            #[cfg(test)]
            shared: AtomicUsize::new(0),
        }
    }

    /// Count `payload` as kept if this frontend and the process have room.
    fn reserve(&self, payload: usize) -> bool {
        if self.payload.fetch_add(payload, Ordering::Relaxed) + payload > self.payload_limit {
            self.payload.fetch_sub(payload, Ordering::Relaxed);
            return false;
        }
        if KEPT_PAYLOAD.fetch_add(payload, Ordering::Relaxed) + payload > PAYLOAD_LIMIT {
            self.release(payload);
            return false;
        }
        true
    }

    fn release(&self, payload: usize) {
        KEPT_PAYLOAD.fetch_sub(payload, Ordering::Relaxed);
        self.payload.fetch_sub(payload, Ordering::Relaxed);
    }

    /// What is kept for the window `bytes` in this context, if its binding
    /// may be used at `address`.
    fn find(
        &self,
        register: &ContextWords,
        known: &ContextWords,
        bytes: &[u8],
        address: u64,
    ) -> Option<&Kept> {
        let first = *bytes.first()?;
        let context = context_hash(register, known);
        let mut lengths = self.lengths[family_slot(context, first)].load(Ordering::Relaxed);
        while lengths != 0 {
            let length = lengths.trailing_zeros() as usize + 1;
            lengths &= lengths - 1;
            // Ascending: a longer key does not fit in this window either.
            let key = bytes.get(..length)?;
            let hash = key_hash(context, key);
            let home = kept_slot(hash);
            for probe in 0..PROBES {
                // Nothing is removed, so an empty slot ends a key's run.
                let Some(kept) = self.kept[(home + probe) & (SLOTS - 1)].get() else {
                    break;
                };
                if kept.is(hash, register, known, key) {
                    // The only key this window can start with. An address its
                    // checked offsets overflow at is not one it was bound for.
                    address.checked_add(kept.max_checked_offset)?;
                    #[cfg(test)]
                    self.shared.fetch_add(1, Ordering::Relaxed);
                    return Some(kept);
                }
            }
        }
        None
    }

    /// Keep `state`, bound from exactly `key` in this context without reading
    /// its address, if this is the second time `key` is bound and there is
    /// room for it.
    fn keep(
        &self,
        register: &ContextWords,
        known: &ContextWords,
        key: &[u8],
        max_checked_offset: u64,
        mut state: RuntimeConstructState,
    ) -> RootBinding<'_> {
        let context = context_hash(register, known);
        let hash = key_hash(context, key);
        if self.sightings[sighting_slot(hash)].swap(hash, Ordering::Relaxed) != hash {
            return RootBinding::Owned(state);
        }
        release_spare_capacity(&mut state);
        let Some(payload) = retained_payload(&state)
            .and_then(|payload| payload.checked_add(key.len() + std::mem::size_of::<Kept>()))
        else {
            return RootBinding::Owned(state);
        };
        if !self.reserve(payload) {
            return RootBinding::Owned(state);
        }
        let mut kept = Box::new(Kept {
            hash,
            context_register: *register,
            context_known_mask: *known,
            bytes: key.into(),
            max_checked_offset,
            state,
        });
        let home = kept_slot(hash);
        for probe in 0..PROBES {
            let slot = &self.kept[(home + probe) & (SLOTS - 1)];
            match slot.set(kept) {
                Ok(()) => {
                    self.lengths[family_slot(context, key[0])]
                        .fetch_or(1 << (key.len() - 1), Ordering::Relaxed);
                    let kept = slot.get().expect("a slot just written holds its binding");
                    return RootBinding::Kept(&kept.state);
                }
                Err(returned) => {
                    kept = returned;
                    let holder = slot.get().expect("a slot that refuses a write is written");
                    if holder.is(hash, register, known, key) {
                        // Another thread kept these bytes between this
                        // decode's lookup and now.
                        break;
                    }
                }
            }
        }
        self.release(payload);
        RootBinding::Owned(kept.state)
    }

    #[cfg(test)]
    fn shared_count(&self) -> usize {
        self.shared.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    fn kept_count(&self) -> usize {
        self.kept.iter().filter(|slot| slot.get().is_some()).count()
    }
}

/// Give back the capacity a binding's vectors grew beyond their length: a
/// kept binding lives as long as its frontend.
fn release_spare_capacity(state: &mut RuntimeConstructState) {
    fn handle(handle: &mut RuntimeHandle) {
        if let Some(state) = &mut handle.subtable_state {
            release_spare_capacity(state);
        }
    }
    state.construct_nodes.shrink_to_fit();
    state.handles.shrink_to_fit();
    state.operands.shrink_to_fit();
    state.context_commit_values.shrink_to_fit();
    state.replaced_wrapper_patterns.shrink_to_fit();
    state.handles.iter_mut().for_each(handle);
    if let Some(exported) = &mut state.exported_handle {
        handle(exported);
    }
}

/// Payload estimate bounds owned binding data. Shared immutable compiler
/// metadata, allocator overhead and the fixed slot table are measured via RSS. `None` for a binding too large to keep.
fn retained_payload(state: &RuntimeConstructState) -> Option<usize> {
    struct Budget {
        bytes: usize,
        states: usize,
    }
    impl Budget {
        fn add(&mut self, bytes: usize) -> Option<()> {
            self.bytes = self.bytes.checked_add(bytes)?;
            (self.bytes <= ENTRY_LIMIT).then_some(())
        }
        fn operand(&mut self, value: &BoundOperand) -> Option<()> {
            if let BoundOperand::NamedVarnode { name, .. } = value {
                self.add(name.len().checked_add(2 * std::mem::size_of::<usize>())?)?;
            }
            Some(())
        }
        fn handle(&mut self, handle: &RuntimeHandle) -> Option<()> {
            // Space names are shared with the compiled frontend's space table
            // (`Arc<str>`), so they are not payload this entry owns.
            if let Some(value) = &handle.debug_value {
                self.operand(value)?;
            }
            if let Some(state) = &handle.subtable_state {
                self.state(state)?;
            }
            Some(())
        }
        fn state(&mut self, state: &RuntimeConstructState) -> Option<()> {
            self.states += 1;
            if self.states > 128 {
                return None;
            }
            self.add(std::mem::size_of::<RuntimeConstructState>())?;
            self.add(
                state
                    .construct_nodes
                    .capacity()
                    .checked_mul(std::mem::size_of::<spine::RuntimeConstructNode>())?,
            )?;
            self.add(
                state
                    .handles
                    .capacity()
                    .checked_mul(std::mem::size_of::<RuntimeHandle>())?,
            )?;
            self.add(
                state
                    .operands
                    .capacity()
                    .checked_mul(std::mem::size_of::<BoundOperand>())?,
            )?;
            self.add(
                state
                    .replaced_wrapper_patterns
                    .capacity()
                    .checked_mul(std::mem::size_of::<(usize, Arc<CompiledDisjointPattern>)>())?,
            )?;
            // The trace's table name and leaf indexes are shared with the
            // frontend's tables, so they are not payload this entry owns.
            if let Some(trace) = &state.match_trace {
                self.add(trace.probes.retained_payload(ENTRY_LIMIT - self.bytes)?)?;
            }
            for handle in &state.handles {
                self.handle(handle)?;
            }
            if let Some(handle) = &state.exported_handle {
                self.handle(handle)?;
            }
            for value in &state.operands {
                self.operand(value)?;
            }
            Some(())
        }
    }
    let mut budget = Budget {
        bytes: 2 * std::mem::size_of::<usize>(),
        states: 0,
    };
    budget.state(state)?;
    Some(budget.bytes)
}

/// The bindings `compiled`'s decodes share, if its slot holds them.
pub(super) fn of(compiled: &CompiledFrontend) -> Option<&RootBindings> {
    compiled.root_bindings.get_or_attach(RootBindings::default)
}

/// Select and bind the instruction at the start of `ctx`'s window, as every
/// decode did before bindings were shared.
fn bind_unshared(
    compiled: &CompiledFrontend,
    ctx: &CompiledInstructionContext<'_>,
    address: u64,
) -> Result<RuntimeConstructState> {
    let selection = select_primary_constructor(compiled, ctx, address, false)?;
    if !selection.constructor.runtime_ready {
        return Err(unsupported_constructor_error(compiled, selection.constructor).into());
    }
    bind_instruction_fast(compiled, RuntimeDecodeStrategy::for_table(), ctx, selection)
        .map_err(|err| typed_template_resolution_error(compiled, err))
}

/// [`bind_unshared`] in the context `ctx` starts in, with how far it read and
/// which address dependencies it had.
pub(super) fn bind_witnessed(
    compiled: &CompiledFrontend,
    ctx: &CompiledInstructionContext<'_>,
    bytes: &[u8],
    address: u64,
) -> Result<(
    Result<RuntimeConstructState>,
    usize,
    binding_address_use::AddressUse,
)> {
    let read_end = Cell::new(0);
    let mut own = CompiledInstructionContext::parse(bytes, address)?;
    own.track_reads(Some(&read_end));
    own.context_register = ctx.context_register;
    own.context_known_mask = ctx.context_known_mask;
    let (bound, witness) = binding_address_use::capture(|| bind_unshared(compiled, &own, address));
    Ok((bound, read_end.get(), witness))
}

/// The root binding of the instruction at the start of `bytes`, at `address`,
/// in the context `ctx` starts in: a kept one if earlier decodes made it,
/// a new one otherwise. `ctx` is the caller's context over the same window
/// and address, not yet advanced; it records the bytes the bind read.
pub(super) fn bind_root<'c>(
    compiled: &'c CompiledFrontend,
    ctx: &CompiledInstructionContext<'_>,
    bytes: &[u8],
    address: u64,
) -> Result<RootBinding<'c>> {
    let bindings = of(compiled).filter(|_| sharing_enabled() && !traced());
    if let Some(kept) = bindings.and_then(|bindings| {
        bindings.find(
            &ctx.context_register,
            &ctx.context_known_mask,
            bytes,
            address,
        )
    }) {
        // What the bind this stands for left behind besides its binding: how
        // far it read, and for a witness around this decode the offsets it
        // checked (it read no address).
        ctx.note_read_end(kept.bytes.len());
        binding_address_use::checked_offset(kept.max_checked_offset);
        #[cfg(debug_assertions)]
        assert_kept_is_fresh(compiled, ctx, bytes, address, kept);
        return Ok(RootBinding::Kept(&kept.state));
    }
    let (bound, read, witness) = bind_witnessed(compiled, ctx, bytes, address)?;
    // Before the error return: a failed bind's reads count too.
    ctx.note_read_end(read);
    let state = bound?;
    match bindings {
        // Kept only if it read no address, and read at least one byte and no
        // byte the window did not have: a missing byte reads as zero in a
        // decision probe, which is a fact about the window, not the bytes.
        Some(bindings)
            if witness.allows_reuse_at(address)
                && (1..=KEY_LIMIT).contains(&read)
                && read <= bytes.len() =>
        {
            Ok(bindings.keep(
                &ctx.context_register,
                &ctx.context_known_mask,
                &bytes[..read],
                witness.max_checked_offset,
                state,
            ))
        }
        _ => Ok(RootBinding::Owned(state)),
    }
}

/// In a build with debug assertions every kept binding handed out is compared
/// with the binding a decode makes without sharing, and so is what that bind
/// read and checked. The comparison's own bind is no part of the decode: a
/// witness around the decode does not see it.
#[cfg(debug_assertions)]
fn assert_kept_is_fresh(
    compiled: &CompiledFrontend,
    ctx: &CompiledInstructionContext<'_>,
    bytes: &[u8],
    address: u64,
    kept: &Kept,
) {
    let (fresh, read, witness) =
        binding_address_use::unobserved(|| bind_witnessed(compiled, ctx, bytes, address))
            .expect("a window a binding was kept for is not empty");
    let fresh = match fresh {
        Ok(fresh) => fresh,
        Err(err) => panic!("a kept binding was handed to a window that does not bind: {err:#}"),
    };
    assert_eq!(
        read,
        kept.bytes.len(),
        "a kept binding was handed to a window whose bind reads other bytes"
    );
    assert!(
        witness.allows_reuse_at(address),
        "a kept binding was handed to an address its bind depends on"
    );
    assert_eq!(
        witness.max_checked_offset, kept.max_checked_offset,
        "a kept binding was handed to a window whose bind checks other offsets"
    );
    let kept = &kept.state;
    assert!(
        same_binding(&fresh, kept),
        "a kept binding differs from the binding of its window at 0x{address:x}:\nkept {kept:?}\nfresh {fresh:?}"
    );
}

/// Whether two bindings are the same tree. Every field is named, so a new one
/// does not go uncompared.
#[cfg(any(debug_assertions, test))]
fn same_binding(left: &RuntimeConstructState, right: &RuntimeConstructState) -> bool {
    use std::sync::Arc;
    fn same_handle(left: &RuntimeHandle, right: &RuntimeHandle) -> bool {
        let RuntimeHandle {
            operand_index,
            spec,
            fixed,
            debug_value,
            subtable_state,
        } = left;
        *operand_index == right.operand_index
            && (Arc::ptr_eq(spec, &right.spec) || **spec == *right.spec)
            && format!("{fixed:?}") == format!("{:?}", right.fixed)
            && format!("{debug_value:?}") == format!("{:?}", right.debug_value)
            && match (subtable_state, &right.subtable_state) {
                (Some(left), Some(right)) => same_binding(left, right),
                (None, None) => true,
                _ => false,
            }
    }
    let RuntimeConstructState {
        subtable_id,
        constructor_id,
        constructor_slot,
        constructor,
        construct_nodes,
        handles,
        exported_handle,
        operands,
        context_register,
        context_known_mask,
        context_commit_values,
        absolute_offset,
        relative_length,
        length,
        match_trace,
        replaced_wrapper_patterns,
    } = left;
    *subtable_id == right.subtable_id
        && *constructor_id == right.constructor_id
        && *constructor_slot == right.constructor_slot
        && (Arc::ptr_eq(constructor, &right.constructor) || **constructor == *right.constructor)
        && format!("{construct_nodes:?}") == format!("{:?}", right.construct_nodes)
        && handles.len() == right.handles.len()
        && handles
            .iter()
            .zip(&right.handles)
            .all(|(left, right)| same_handle(left, right))
        && match (exported_handle, &right.exported_handle) {
            (Some(left), Some(right)) => same_handle(left, right),
            (None, None) => true,
            _ => false,
        }
        && format!("{operands:?}") == format!("{:?}", right.operands)
        && *context_register == right.context_register
        && *context_known_mask == right.context_known_mask
        && *context_commit_values == right.context_commit_values
        && *absolute_offset == right.absolute_offset
        && *relative_length == right.relative_length
        && *length == right.length
        && format!("{match_trace:?}") == format!("{:?}", right.match_trace)
        && format!("{replaced_wrapper_patterns:?}")
            == format!("{:?}", right.replaced_wrapper_patterns)
}

/// Whether a decoder trace is on. A trace prints from inside a bind, which a
/// decode that is handed a kept binding does not run.
fn traced() -> bool {
    use crate::runtime::diagnostics;
    diagnostics::terminal_reselect_trace_enabled()
        || diagnostics::terminal_verify_trace_enabled()
        || diagnostics::sleigh_build_debug_enabled()
}

#[cfg(not(test))]
fn sharing_enabled() -> bool {
    true
}

#[cfg(test)]
thread_local! {
    static UNSHARED: Cell<bool> = const { Cell::new(false) };
}

#[cfg(test)]
fn sharing_enabled() -> bool {
    !UNSHARED.with(Cell::get)
}

/// Run `decode` with every root bind made anew, as before bindings were
/// shared: the reference a differential test compares shared decodes with.
#[cfg(test)]
fn unshared<T>(decode: impl FnOnce() -> T) -> T {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            UNSHARED.with(|unshared| unshared.set(self.0));
        }
    }
    let _restore = Restore(UNSHARED.with(|unshared| unshared.replace(true)));
    decode()
}

#[cfg(test)]
#[path = "root_binding_tests.rs"]
mod tests;
