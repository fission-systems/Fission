/-!
# Semantics of the P-code fragment `formal::lift` admits

These are the meanings of the nodes of `BitExpr`
(`crates/fission-dir/src/formal/expr.rs`), one definition per node kind,
written to agree with `fission-emulator`'s P-code interpreter. A proof about
a statement built from these definitions is a proof about that P-code only
as far as the lift, these definitions and the interpreter agree; the
agreement is tested (concrete cases checked here by `#guard`, and random
programs by the Rust test `lean_semantics_agree_with_the_emulator`), not
proved.

Values are bit-vectors of their node's width. Comparisons produce 1 or 0 at
the node's own width, as the interpreter writes its 0/1 result. Shifts read the
amount as an unsigned number; an amount at or past the width gives 0.
Conversions to a narrower width keep the low bits.

Nothing here is an axiom, and nothing uses `native_decide` or `implemented_by`.
-/

namespace Fission.PCode

/-- A predicate as a value of width `w`. -/
def ofBool (w : Nat) (b : Bool) : BitVec w := if b then 1#w else 0#w

def add (a b : BitVec w) : BitVec w := a + b
def sub (a b : BitVec w) : BitVec w := a - b
def mul (a b : BitVec w) : BitVec w := a * b
def band (a b : BitVec w) : BitVec w := a &&& b
def bor (a b : BitVec w) : BitVec w := a ||| b
def bxor (a b : BitVec w) : BitVec w := a ^^^ b

def eq (v : Nat) (a b : BitVec w) : BitVec v := ofBool v (a == b)
def ne (v : Nat) (a b : BitVec w) : BitVec v := ofBool v (a != b)
def ult (v : Nat) (a b : BitVec w) : BitVec v := ofBool v (a.ult b)
def ule (v : Nat) (a b : BitVec w) : BitVec v := ofBool v (a.ule b)
def slt (v : Nat) (a b : BitVec w) : BitVec v := ofBool v (a.slt b)
def sle (v : Nat) (a b : BitVec w) : BitVec v := ofBool v (a.sle b)

/-- `n < w`, stated on bit-vectors so `bv_decide` can use it. When `m` bits
cannot hold `w`, every amount is below it. -/
def inRange (w : Nat) (n : BitVec m) : Bool :=
  if w < 2 ^ m then n.ult (BitVec.ofNat m w) else true

/-- Left shift by an unsigned amount of any width.

An amount at or past the width gives 0 without being shifted by: `a <<< n`
with an amount near `2 ^ 64` makes Lean compute a shift that large, and it
aborts (`Nat.shiftl exponent is too big`). The meaning is the same either way. -/
def shl (a : BitVec w) (n : BitVec m) : BitVec w := if inRange w n then a <<< n else 0
/-- Logical right shift by an unsigned amount of any width; see `shl`. -/
def lshr (a : BitVec w) (n : BitVec m) : BitVec w := if inRange w n then a >>> n else 0

/-- Zero-extend (or, to a narrower width, keep the low bits). -/
def zext (v : Nat) (a : BitVec w) : BitVec v := a.setWidth v
/-- Sign-extend (or, to a narrower width, keep the low bits). -/
def sext (v : Nat) (a : BitVec w) : BitVec v := a.signExtend v
/-- P-code `SUBPIECE`: `v` bits starting `lsb` bits from the bottom. -/
def subpiece (v : Nat) (lsb : Nat) (a : BitVec w) : BitVec v := (a >>> lsb).setWidth v

end Fission.PCode

-- Spot checks of the boundary cases the interpreter defines.
open Fission.PCode in
#guard shl (0x80#8) (8#8) = 0#8
open Fission.PCode in
#guard shl (0x81#8) (7#3) = 0x80#8
open Fission.PCode in
#guard lshr (0x80#8) (200#8) = 0#8
open Fission.PCode in
#guard slt 8 (0x80#8) (0x01#8) = 1#8
open Fission.PCode in
#guard ult 1 (0x80#8) (0x01#8) = 0#1
open Fission.PCode in
#guard sext 16 (0x80#8) = 0xff80#16
open Fission.PCode in
#guard zext 4 (0xab#8) = 0xb#4
open Fission.PCode in
#guard subpiece 8 8 (0xabcd#16) = 0xab#8
open Fission.PCode in
#guard subpiece 8 64 (0xabcd#16) = 0#8
open Fission.PCode in
#guard shl (0x1#64) (0xffffffffffffffff#64) = 0#64
open Fission.PCode in
#guard lshr (0x8000000000000000#64) (0x3f#64) = 1#64
open Fission.PCode in
#guard shl (0x1#8) (0x1#1) = 0x2#8
