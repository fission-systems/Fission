mod elf_embedded;
mod major_risc;
mod mcu_legacy;
mod mcu_risc;
mod selected_entries;
#[cfg(test)]
mod tests;
mod vm_and_retro;
mod win32_and_x86;

pub use elf_embedded::*;
pub use major_risc::*;
pub use mcu_legacy::*;
pub use mcu_risc::*;
pub use selected_entries::*;
pub use vm_and_retro::*;
pub use win32_and_x86::*;

use super::{Endianness, typed_abi::TypedAbi};

/// Describes how a particular ABI passes arguments, receives return values,
/// and manages the return address for HLE function interception.
pub trait CallingConvention: Send + Sync {
    /// Fixed-prototype typed call support; unknown ABIs refuse rather than
    /// falling back to integer argument slots.
    fn typed_abi(&self) -> Option<TypedAbi> {
        None
    }

    /// Names of the registers used for the first N integer arguments (in order).
    /// If the caller needs more args than this list covers, `stack_arg_offset` is used.
    fn arg_regs(&self) -> &[&'static str];

    /// Name of the register that holds the integer return value.
    fn return_reg(&self) -> &'static str;

    /// Other registers an integer result is also returned in. m68k Linux GCC
    /// returns a pointer in `A0` and an integer in `D0`, and a stand-in does
    /// not know which its caller reads.
    fn return_reg_mirrors(&self) -> &'static [&'static str] {
        &[]
    }

    /// Name of the register that holds the return address, if the architecture
    /// stores it in a link register (ARM lr, MIPS ra). Returns `None` for
    /// stack-based return (x86 call/ret).
    fn return_addr_reg(&self) -> Option<&'static str>;

    /// Byte offset from the stack pointer of the `n`-th *extra* argument
    /// (i.e., arguments beyond `arg_regs().len()`). `n` is zero-indexed
    /// within the overflow region.
    ///
    /// x86-64 Win64: offset = 0x28 + n * 8  (4 slots shadow space + retaddr)
    /// x86-64 SysV:  offset = 0x00 + n * 8  (no shadow space)
    ///
    /// Where [`Self::stack_grows_up`], the argument is below the stack pointer
    /// and this is its negative offset in two's complement: add it wrapping.
    fn stack_arg_offset(&self, n: usize) -> u64;

    /// Whether a function's frame lies above the stack pointer it is entered
    /// with, and the caller's frame and stack arguments below it (PA-RISC).
    fn stack_grows_up(&self) -> bool {
        false
    }

    /// The register that holds the image's data pointer in every function,
    /// and the linker symbol of its value.
    fn global_pointer(&self) -> Option<(&'static str, &'static str)> {
        None
    }

    /// The callee returns to `return_addr_reg() + return_addr_offset()`.
    /// MicroBlaze `brlid r15` leaves the call's own address in r15 and
    /// `rtsd r15, 8` returns past the call and its delay slot; SPARC `call`
    /// leaves it in `%o7` and `ret`/`retl` jump to `%o7 + 8`. Link-register
    /// ABIs that hold the return address itself, and stack-return ones, use 0.
    fn return_addr_offset(&self) -> u64 {
        0
    }

    /// Where a stack-return ABI keeps the return address at a function's entry,
    /// in bytes above the stack pointer. A push that stores and then decrements
    /// (HC05/HC08/HCS08, STM8) leaves the stack pointer on the next free byte,
    /// one below the address.
    fn return_slot_offset(&self) -> u64 {
        0
    }

    /// Whether [`Self::arg_regs`], [`Self::stack_arg_offset`] and
    /// [`Self::return_addr_reg`] are enough to call a function: every argument
    /// takes one pointer-sized slot, in order. Not so on the 8-bit parts whose
    /// compilers pick a register by the argument's width (STM8 `A` or `X`), pass
    /// the rest in single stack bytes or in fixed memory, or whose stack is
    /// outside data memory (MCS-51) or one page with an address stored one short
    /// of the return (6502). A frame built there gives a function arguments it was
    /// never passed.
    fn models_call_frame(&self) -> bool {
        true
    }

    /// Registers the ABI gives a fixed value at every function entry, beyond
    /// the stack pointer, the return address and the arguments.
    fn entry_registers(&self) -> &[(&'static str, u64)] {
        &[]
    }

    /// Whether a caller passes arguments where [`Self::arg_regs`] and
    /// [`Self::stack_arg_offset`] say. `false` for a virtual machine whose
    /// parameters live in the callee's frame (JVM locals, Dalvik input
    /// registers): writing them elsewhere would run the method on zeros.
    fn takes_call_arguments(&self) -> bool {
        true
    }

    /// The register pair that carries a return value twice the register width,
    /// as `[low word, high word]`, for the target's byte order.
    ///
    /// `None` where the ABI returns such a value in one register (a 64-bit
    /// target), or where this table does not know the pair. A caller that
    /// needs the wide value must then treat its width as unresolved instead
    /// of reading one register.
    fn wide_return_regs(&self, _endian: Endianness) -> Option<[&'static str; 2]> {
        None
    }

    /// The registers a floating-point or vector result can come back in, `None` where this table
    /// does not know them.
    fn fp_return_regs(&self) -> Option<&'static [&'static str]> {
        self.typed_abi().map(TypedAbi::fp_return_registers)
    }

    /// The integer registers a callee may leave holding anything: the ABI's
    /// caller-saved set, the return register included. A caller that needs
    /// one of them after a call saves it first, so a stand-in for the callee
    /// may overwrite every one.
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }

    /// Constant the ABI subtracts from the stack pointer: the frame lives at
    /// `sp + stack_bias()`. SPARC V9 uses 2047 (0x7ff); every other ABI 0.
    fn stack_bias(&self) -> u64 {
        0
    }

    /// Bytes above the (biased) stack pointer that the ABI reserves for
    /// the register-window save area, which the process entry's argument
    /// block starts past: glibc's sparc64 `_start` reads argc at
    /// `%sp + STACK_BIAS + 16*8`. Zero for ABIs without register windows.
    fn register_window_save_bytes(&self) -> u64 {
        0
    }

    /// Extra stack bytes popped by the callee on return (e.g. x86-32 `stdcall` `ret N`).
    /// Defaults to 0 for caller-cleanup conventions (`cdecl`, `SysV64`, `Win64`, RISC ABIs).
    fn callee_pop_bytes(&self, _func_name: &str) -> u64 {
        0
    }

    /// Whether [`Self::callee_pop_bytes`] is an answer for `func_name` rather
    /// than a default. A convention whose callee never pops (everything but
    /// x86-32 `stdcall`) always knows.
    fn callee_pop_known(&self, _func_name: &str) -> bool {
        true
    }
}

// --- helpers ---

pub(crate) fn le_bytes_to_u64(bytes: &[u8]) -> u64 {
    let mut val = 0u64;
    for (i, &b) in bytes.iter().enumerate() {
        val |= (b as u64) << (i * 8);
    }
    val
}
