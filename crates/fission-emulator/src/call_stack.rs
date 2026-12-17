//! The shadow call stack a debugger reads a backtrace from.
//!
//! Built from the p-code the guest runs, never from mnemonics or unwind
//! tables, so it is the same logic on every architecture:
//!
//! - a `CALL`/`CALLIND` pushes a frame (call site, its fall-through as the
//!   return address, the stack pointer after the instruction);
//! - a taken branch to some frame's return address, with the stack pointer
//!   above the slot that frame's call left, pops that frame and every frame
//!   above it. That one rule covers `ret`, a stub's simulated return and a
//!   `longjmp` that lands on a return address;
//! - an HLE stub entered through a call names that call's frame.
//!
//! Only taken transfers are checked, never a fall-through: a run cut into
//! blocks at different places (a single step, an instruction budget, a
//! breakpoint) then sees the same transfers and keeps the same stack.
//!
//! "Above the slot" depends on where the return address lives. On a
//! stack-return architecture (x86) the call pushed it, and a return pops it,
//! so the stack pointer ends strictly above the one the call left. On a
//! link-register one (ARM, AArch64, RISC-V) the call leaves the stack pointer
//! alone and so does the return: there it is "at or above".

/// How a frame came to be on the stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameOrigin {
    /// The guest called the function (a p-code `CALL`/`CALLIND`), or an HLE
    /// stub transferred to it the way a call would (`__libc_start_main`
    /// entering `main`).
    Call,
    /// The outermost frame of a run that began in the middle of a function.
    /// Reserved: nothing in the emulator produces it yet.
    Start,
}

/// One live call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallFrame {
    /// Where the call went: the call's target, or for an HLE stub that
    /// continued the call into guest code, that code.
    pub callee: u64,
    /// The guest instruction that made the call.
    pub call_site: u64,
    /// Where the callee returns to: the call instruction's fall-through.
    pub return_address: u64,
    /// The stack pointer right after the call instruction.
    pub sp_after_call: u64,
    /// The HLE stub's name when the callee is one.
    pub procedure: Option<String>,
    pub origin: FrameOrigin,
}

/// The most frames kept. Past it the outermost frames are discarded (in
/// chunks of an eighth, so a deep recursion does not shift the stack on every
/// call) and counted in [`CallStack::dropped`]: a backtrace wants the
/// innermost frames, and a runaway recursion must not grow memory without
/// limit. 131,072 frames is about 8 MiB.
pub const MAX_CALL_STACK_FRAMES: usize = 1 << 17;

/// Buckets in [`ReturnFilter`]: a power of two.
const RETURN_FILTER_BUCKETS: usize = 256;

/// How many live frames return to an address in each hash bucket: a counting
/// filter over the frames' return addresses.
///
/// Every taken branch asks the call stack whether it is a return, and nearly
/// all of them (loop back-edges, `if`s) go nowhere near a return address.
/// An empty bucket answers "no frame returns there" with one multiply and one
/// load, before the stack pointer is read; a non-empty one may be a
/// collision, and the frames decide. It is a pure function of the frames, so
/// it changes no answer.
#[derive(Clone, PartialEq, Eq)]
struct ReturnFilter([u32; RETURN_FILTER_BUCKETS]);

impl ReturnFilter {
    fn bucket(address: u64) -> usize {
        // Fibonacci hashing: the top bits of the product mix every input bit.
        (address.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as usize & (RETURN_FILTER_BUCKETS - 1)
    }

    fn add(&mut self, address: u64) {
        self.0[Self::bucket(address)] += 1;
    }

    fn remove(&mut self, address: u64) {
        self.0[Self::bucket(address)] -= 1;
    }

    fn may_contain(&self, address: u64) -> bool {
        self.0[Self::bucket(address)] != 0
    }
}

impl std::fmt::Debug for ReturnFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Derived from the frames, which are printed beside it.
        f.write_str("ReturnFilter")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CallStack {
    frames: Vec<CallFrame>,
    /// Outermost frames discarded at the limit.
    dropped: u64,
    limit: usize,
    /// The frames' return addresses; kept in step with `frames` by every
    /// method that adds or removes one.
    returns: ReturnFilter,
}

impl Default for CallStack {
    fn default() -> Self {
        Self::with_limit(MAX_CALL_STACK_FRAMES)
    }
}

impl CallStack {
    pub(crate) fn with_limit(limit: usize) -> Self {
        Self {
            frames: Vec::new(),
            dropped: 0,
            limit: limit.max(1),
            returns: ReturnFilter([0; RETURN_FILTER_BUCKETS]),
        }
    }

    /// Whether a transfer to `target` could pop a frame: `false` means no
    /// live frame returns to `target`, so [`Self::transfer`] would do nothing
    /// whatever the stack pointer. `true` may be a hash collision.
    pub(crate) fn may_return_to(&self, target: u64) -> bool {
        self.returns.may_contain(target)
    }

    /// Drop every frame from `index` up.
    fn truncate(&mut self, index: usize) {
        for frame in &self.frames[index..] {
            self.returns.remove(frame.return_address);
        }
        self.frames.truncate(index);
    }

    pub(crate) fn frames(&self) -> &[CallFrame] {
        &self.frames
    }

    pub(crate) fn dropped(&self) -> u64 {
        self.dropped
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    /// Heap held, for the TTD retention budget.
    pub(crate) fn approx_bytes(&self) -> usize {
        self.frames.capacity() * std::mem::size_of::<CallFrame>()
            + self
                .frames
                .iter()
                .filter_map(|frame| frame.procedure.as_ref())
                .map(String::capacity)
                .sum::<usize>()
    }

    pub(crate) fn push(&mut self, frame: CallFrame) {
        if self.frames.len() >= self.limit {
            let chunk = (self.limit / 8).max(1).min(self.frames.len());
            for gone in self.frames.drain(..chunk) {
                self.returns.remove(gone.return_address);
            }
            self.dropped = self.dropped.saturating_add(chunk as u64);
        }
        self.returns.add(frame.return_address);
        self.frames.push(frame);
    }

    /// Control was transferred to `target` with the stack pointer at `sp`.
    pub(crate) fn transfer(&mut self, target: u64, sp: u64, link_register: bool) {
        let above = |frame: &CallFrame| {
            if link_register {
                sp >= frame.sp_after_call
            } else {
                sp > frame.sp_after_call
            }
        };
        // From the top down, through the frames the stack pointer is above;
        // the outermost of them returning to `target` goes with everything
        // above it. A frame the stack pointer is not above ends the search:
        // the frames under it were made earlier, higher up the stack.
        let mut pop_from = None;
        for (index, frame) in self.frames.iter().enumerate().rev() {
            if !above(frame) {
                break;
            }
            if frame.return_address == target {
                pop_from = Some(index);
            }
        }
        if let Some(index) = pop_from {
            self.truncate(index);
        }
    }

    /// An HLE stub named `name` is being dispatched with the stack pointer at
    /// `sp`. If the innermost call left exactly that stack pointer, the stub
    /// is what that call reached (directly or through a PLT jump): name the
    /// frame and return its index.
    pub(crate) fn enter_stub(&mut self, sp: u64, name: &str) -> Option<usize> {
        let index = self.frames.len().checked_sub(1)?;
        let top = &mut self.frames[index];
        if top.sp_after_call != sp {
            return None;
        }
        if top.procedure.as_deref() != Some(name) {
            top.procedure = Some(name.to_string());
        }
        Some(index)
    }

    /// The stub whose frame is `stub_frame` (see [`Self::enter_stub`])
    /// transferred control to `target`, leaving the stack pointer at `sp` and
    /// `return_slot` where a callee finds its return address.
    ///
    /// Which kind of transfer it was is read off the machine it left:
    ///
    /// - the stack pointer above the innermost frame's: a return, as a
    ///   `longjmp` makes. Every frame it is above goes; then `target` is a
    ///   transfer like any other;
    /// - the stub's own frame, unchanged return address: the call goes on
    ///   into `target` (a lazy PLT binding), in the same frame;
    /// - anything else: a new call the stub made on the guest's behalf
    ///   (`__libc_start_main` entering `main`). Its call site is the stub's
    ///   call site, or `fallback_site` when the stub was not reached by a
    ///   call.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stub_jump(
        &mut self,
        stub_frame: Option<usize>,
        target: u64,
        sp: u64,
        return_slot: Option<u64>,
        link_register: bool,
        fallback_site: u64,
        procedure: Option<String>,
    ) {
        if self.frames.last().is_some_and(|top| sp > top.sp_after_call) {
            let mut keep = self.frames.len();
            while keep > 0 && sp > self.frames[keep - 1].sp_after_call {
                keep -= 1;
            }
            self.truncate(keep);
            self.transfer(target, sp, link_register);
            return;
        }
        let stub = stub_frame.filter(|&index| index + 1 == self.frames.len());
        if let Some(index) = stub {
            let frame = &mut self.frames[index];
            if frame.sp_after_call == sp && return_slot == Some(frame.return_address) {
                frame.callee = target;
                frame.procedure = procedure;
                return;
            }
        }
        let call_site = stub
            .map(|index| self.frames[index].call_site)
            .unwrap_or(fallback_site);
        self.push(CallFrame {
            callee: target,
            call_site,
            return_address: return_slot.unwrap_or(0),
            sp_after_call: sp,
            procedure,
            origin: FrameOrigin::Call,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(return_address: u64, sp_after_call: u64) -> CallFrame {
        CallFrame {
            callee: 0x1000,
            call_site: return_address - 5,
            return_address,
            sp_after_call,
            procedure: None,
            origin: FrameOrigin::Call,
        }
    }

    /// The filter recomputed from the frames alone.
    fn filter_of(stack: &CallStack) -> ReturnFilter {
        let mut fresh = ReturnFilter([0; RETURN_FILTER_BUCKETS]);
        for frame in stack.frames() {
            fresh.add(frame.return_address);
        }
        fresh
    }

    #[test]
    fn the_return_filter_stays_in_step_with_the_frames() {
        let mut stack = CallStack::with_limit(16);
        for depth in 0..40u64 {
            stack.push(frame(0x100 + depth, 0x8000 - 8 * depth));
            assert_eq!(stack.returns, filter_of(&stack), "push past the limit");
        }
        // A return pops the top frames.
        let target = stack.frames()[10].return_address;
        let sp = stack.frames()[10].sp_after_call + 8;
        stack.transfer(target, sp, false);
        assert_eq!(stack.frames().len(), 10);
        assert_eq!(stack.returns, filter_of(&stack), "transfer");
        // A stub raising the stack pointer pops before transferring.
        let sp = stack.frames()[6].sp_after_call + 4;
        let stub = stack.enter_stub(stack.frames()[9].sp_after_call, "longjmp");
        stack.stub_jump(stub, 0x9999, sp, Some(0), false, 0x1, None);
        assert_eq!(stack.frames().len(), 6);
        assert_eq!(stack.returns, filter_of(&stack), "stub_jump return");
        // A stub calling for the guest pushes.
        let top_sp = stack.frames()[5].sp_after_call;
        let stub = stack.enter_stub(top_sp, "__libc_start_main");
        stack.stub_jump(stub, 0x5000, top_sp, Some(0xEE), false, 0x1, None);
        assert_eq!(stack.returns, filter_of(&stack), "stub_jump call");
        for frame in stack.frames() {
            assert!(stack.may_return_to(frame.return_address));
        }
        stack.transfer(stack.frames()[0].return_address, u64::MAX, false);
        assert!(stack.is_empty());
        assert_eq!(stack.returns, filter_of(&stack), "emptied");
        assert!(!stack.may_return_to(0x100));
    }

    #[test]
    fn past_the_limit_the_outermost_frames_go_and_are_counted() {
        let mut stack = CallStack::with_limit(16);
        for depth in 0..40u64 {
            stack.push(frame(0x100 + depth, 0x8000 - 8 * depth));
        }
        assert!(stack.frames().len() <= 16);
        assert_eq!(stack.frames().len() as u64 + stack.dropped(), 40);
        assert_eq!(
            stack.frames().last().map(|f| f.return_address),
            Some(0x100 + 39),
            "the innermost frame is kept"
        );
    }

    #[test]
    fn a_link_register_return_leaves_the_stack_pointer_where_the_call_did() {
        let mut stack = CallStack::default();
        stack.push(frame(0x104, 0x8000));
        stack.transfer(0x104, 0x8000, false);
        assert_eq!(stack.frames().len(), 1, "x86: not above the pushed slot");
        stack.transfer(0x104, 0x8000, true);
        assert!(
            stack.is_empty(),
            "link register: at the call's SP is a return"
        );
    }

    #[test]
    fn a_stub_continuing_its_call_keeps_one_frame() {
        let mut stack = CallStack::default();
        stack.push(frame(0x104, 0x8000));
        let stub = stack.enter_stub(0x8000, "resolver");
        assert_eq!(stub, Some(0));
        stack.stub_jump(stub, 0x5000, 0x8000, Some(0x104), false, 0x1, None);
        assert_eq!(stack.frames().len(), 1);
        assert_eq!(stack.frames()[0].callee, 0x5000);
        assert_eq!(stack.frames()[0].procedure, None);
    }

    #[test]
    fn a_stub_calling_for_the_guest_pushes_at_its_call_site() {
        let mut stack = CallStack::default();
        stack.push(frame(0x104, 0x8000));
        let stub = stack.enter_stub(0x8000, "__libc_start_main");
        stack.stub_jump(stub, 0x5000, 0x8000, Some(0xEE), false, 0x1, None);
        assert_eq!(stack.frames().len(), 2);
        let pushed = &stack.frames()[1];
        assert_eq!(
            (pushed.callee, pushed.call_site, pushed.return_address),
            (0x5000, 0x104 - 5, 0xEE)
        );
        assert_eq!(
            stack.frames()[0].procedure.as_deref(),
            Some("__libc_start_main")
        );
    }

    #[test]
    fn a_stub_raising_the_stack_pointer_returns_instead_of_calling() {
        let mut stack = CallStack::default();
        stack.push(frame(0x104, 0x8000));
        stack.push(frame(0x204, 0x7F00));
        stack.push(frame(0x304, 0x7E00));
        let stub = stack.enter_stub(0x7E00, "longjmp");
        stack.stub_jump(stub, 0x150, 0x7F80, Some(0), false, 0x1, None);
        assert_eq!(stack.frames(), &[frame(0x104, 0x8000)]);
    }
}
