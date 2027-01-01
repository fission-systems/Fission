# Fission Compiler — COMP-09 Register ALU instruction selection

**Status** Implemented for AArch64 and RV64I, 2027-01-02.

[COMP-08](2026-12-29-fission-compiler-comp08.md) established how to encode an
instruction form. The native backends still chose every form by hand. This
first selection step derives the two implementations of `alu` from the P-code
that SLEIGH lifts from encoded words. The shared lowering still decides which
operation to request, including extension and narrowing for smaller types.

## Selection rule

For each target, take the declared three-register forms whose domains cover
every general register the lowering uses in every position. Encode a tuple of
three distinct registers and lift exactly one four-byte instruction. Read the
register locations and temporary space from the compiled spec.

The result must be a single final write to the requested destination. Track
64-bit inputs through copies and disjoint, single-assignment temporaries.
Recognize add, subtract, AND, OR, XOR and three shifts in operand order. Each
shift must consume the low six bits of its count. Both a literal mask and
constant subtraction producing the mask occur in the specs.

The AArch64 spec writes four private scratch flags even for a non-flag-setting
add. The target declares their exact names. Only carry and comparison results
may go there. An architectural flag write, memory effect, branch, unrecognized
input or additional register write disqualifies the candidate.

Require exactly one candidate per operation. Check it again on every ordered
triple of the three temporaries and eight argument registers, including
overlaps. A missing, ambiguous or inconsistent choice stops generation.
The compiler uses the resulting typed matches in `backend/native/selection.rs`
without loading the spec at run time.

## Evidence and limits

The ordinary test suite regenerates the selection and compares the file. It
checks 8 × 11³ words per target at one address, relative to Fission's SLEIGH
decoder. The native integration suite also compiles C and compares emulated
results with Rust arithmetic for 18 × 18 input pairs per operation and target.
Golden text and every-form fixtures constrain the bytes independently of
regeneration. These checks do not prove hardware equivalence.

This step searches existing templates only. Immediate forms, comparisons,
multiplication, division, memory operations, control flow and multi-instruction
sequences retain their existing selection. Register allocation is unchanged.
