/-!
# Fixed-width words

Use Lean's `BitVec w` operations directly. Widths are bits. The mathematics
also applies outside the Rust word-rewrite domain. Only the checked boundary
admits a payload from that domain. No implicit promotion of mixed widths.
-/

namespace Fission.Foundation

abbrev Raw := BitVec 64

/-- Domain of the scalar word simplifier, independent of the full solver limit. -/
def wordWidth (w : Nat) : Bool := decide (1 ≤ w ∧ w ≤ 64)

theorem wordWidth_iff {w : Nat} : wordWidth w = true ↔ 1 ≤ w ∧ w ≤ 64 := by
  simp [wordWidth]

def decode (w : Nat) (raw : Raw) : Option (BitVec w) :=
  if wordWidth w then some (raw.setWidth w) else none

theorem decode_rejects (raw : Raw) (w : Nat) :
    decode w raw = none ↔ w = 0 ∨ 64 < w := by
  simp [decode, wordWidth]
  omega

/-- The low w bits retained in the original 64-bit container. -/
def masked (w : Nat) (raw : Raw) : Raw :=
  raw &&& (BitVec.allOnes w).setWidth 64

theorem masked_toNat {w : Nat} (hw : w ≤ 64) (raw : Raw) :
    (masked w raw).toNat = raw.toNat % 2^w := by
  rw [masked, BitVec.toNat_and, BitVec.toNat_setWidth_of_le hw,
    BitVec.toNat_allOnes, Nat.and_two_pow_sub_one_eq_mod]

theorem masked_low {w : Nat} (hw : w ≤ 64) (raw : Raw) :
    (masked w raw).setWidth w = raw.setWidth w := by
  apply BitVec.eq_of_toNat_eq
  rw [BitVec.toNat_setWidth, masked_toNat hw, Nat.mod_mod, BitVec.toNat_setWidth]

theorem masked_zero_iff {w : Nat} (hw : w ≤ 64) (raw : Raw) :
    masked w raw = 0 ↔ raw.setWidth w = 0 := by
  constructor
  · intro h
    rw [← masked_low hw, h]
    simp
  · intro h
    apply BitVec.eq_of_toNat_eq
    rw [masked_toNat hw, ← BitVec.toNat_setWidth, h]
    simp

theorem masked_full (raw : Raw) : masked 64 raw = raw := by
  simpa using masked_low (Nat.le_refl 64) raw

theorem decode_masked {w : Nat} (hw : wordWidth w) (raw : Raw) :
    decode w (masked w raw) = some (BitVec.ofNat w raw.toNat) := by
  simp only [decode, hw, ite_true, masked_low (wordWidth_iff.mp hw).2, BitVec.ofNat_toNat]

/-- First wrap in the host word, then mask. The result at w bits is exactly
the modular operation on the two truncated operands. -/
theorem wrap_arithmetic {w : Nat} (hw : w ≤ 64) (x y : Raw) :
    (masked w (x + y)).setWidth w = x.setWidth w + y.setWidth w ∧
    (masked w (x - y)).setWidth w = x.setWidth w - y.setWidth w ∧
    (masked w (x * y)).setWidth w = x.setWidth w * y.setWidth w := by
  simp only [masked_low hw, BitVec.sub_eq_add_neg, BitVec.setWidth_add _ _ hw,
    BitVec.setWidth_neg_of_le hw, BitVec.setWidth_mul _ _ hw, and_self]

theorem low_bitwise {w : Nat} (x y : Raw) :
    (x &&& y).setWidth w = (x.setWidth w &&& y.setWidth w) ∧
    (x ||| y).setWidth w = (x.setWidth w ||| y.setWidth w) ∧
    (x ^^^ y).setWidth w = (x.setWidth w ^^^ y.setWidth w) :=
  ⟨BitVec.setWidth_and, BitVec.setWidth_or, BitVec.setWidth_xor⟩

variable {w v : Nat}

theorem interpret (x : BitVec w) :
    x.toInt = if 2 * x.toNat < 2^w then (x.toNat : Int) else (x.toNat : Int) - ↑(2^w : Nat) :=
  BitVec.toInt_eq_toNat_cond x

theorem extend (h : w ≤ v) (x : BitVec w) :
    (x.setWidth v).toNat = x.toNat ∧ (x.signExtend v).toInt = x.toInt ∧
    (x.setWidth v).setWidth w = x :=
  ⟨BitVec.toNat_setWidth_of_le h, BitVec.toInt_signExtend_of_le h,
    (BitVec.setWidth_setWidth_of_le x h).trans (BitVec.setWidth_eq x)⟩

theorem split_concat (hi : BitVec w) (lo : BitVec v) :
    (hi ++ lo).toNat = hi.toNat * 2^v + lo.toNat ∧
    (hi ++ lo).extractLsb' v w = hi ∧ (hi ++ lo).extractLsb' 0 v = lo :=
  ⟨BitVec.toNat_append_eq_mul_add hi lo, BitVec.extractLsb'_append_eq_left,
    BitVec.extractLsb'_append_eq_right⟩

/-- Guard before evaluating a left shift. The count is unsigned and unbounded. -/
def shl (x : BitVec w) (n : Nat) : BitVec w := if n < w then x <<< n else 0

theorem shl_eq (x : BitVec w) (n : Nat) : shl x n = x <<< n := by
  unfold shl
  split
  · rfl
  · exact (BitVec.shiftLeft_eq_zero (by omega)).symm

theorem overshift (x : BitVec w) {n : Nat} (h : w ≤ n) :
    shl x n = 0 ∧ x >>> n = 0 ∧
    x.sshiftRight n = (if x.msb then BitVec.allOnes w else 0) := by
  refine ⟨by simp [shl, Nat.not_lt.mpr h], BitVec.ushiftRight_eq_zero h, ?_⟩
  cases hm : x.msb with
  | false => exact (BitVec.sshiftRight_eq_of_msb_false hm).trans (BitVec.ushiftRight_eq_zero h)
  | true =>
    rw [BitVec.sshiftRight_eq_of_msb_true hm, BitVec.ushiftRight_eq_zero h, BitVec.not_zero]
    rfl

theorem rotate_count (x : BitVec w) (n : Nat) :
    x.rotateLeft (n % w) = x.rotateLeft n ∧ x.rotateRight (n % w) = x.rotateRight n :=
  ⟨BitVec.rotateLeft_mod_eq_rotateLeft, BitVec.rotateRight_mod_eq_rotateRight⟩

theorem carry_iff (x y : BitVec w) :
    x.uaddOverflow y = true ↔ 2^w ≤ x.toNat + y.toNat := by
  simp [BitVec.uaddOverflow]

theorem signed_exact (x y : BitVec w) :
    (x.saddOverflow y ≠ true → (x + y).toInt = x.toInt + y.toInt) ∧
    (x.ssubOverflow y ≠ true → (x - y).toInt = x.toInt - y.toInt) :=
  ⟨BitVec.toInt_add_of_not_saddOverflow, BitVec.toInt_sub_of_not_ssubOverflow⟩

/- The integer evaluator's value policy. This does not extend formal::lift.
The emulator's warnings and machine effects are outside this definition. -/
namespace Evaluator

def udiv (x y : BitVec w) := if y = 0 then 0 else x / y
def urem (x y : BitVec w) := if y = 0 then 0 else x % y
def sdiv (x y : BitVec w) := if y = 0 then 0 else x.sdiv y
def srem (x y : BitVec w) := if y = 0 then 0 else x.srem y

theorem div_zero (x : BitVec w) :
    udiv x 0 = 0 ∧ urem x 0 = 0 ∧ sdiv x 0 = 0 ∧ srem x 0 = 0 := by
  simp [udiv, urem, sdiv, srem]

end Evaluator

/- The solver follows SMT-LIB's total operations. In particular, ordinary
Lean unsigned division returns zero at zero, unlike smtUDiv. -/
namespace SMT

abbrev udiv (x y : BitVec w) := x.smtUDiv y
abbrev urem (x y : BitVec w) := x % y
abbrev sdiv (x y : BitVec w) := x.smtSDiv y
abbrev srem (x y : BitVec w) := x.srem y
abbrev smod (x y : BitVec w) := x.smod y

theorem div_zero (x : BitVec w) :
    udiv x 0 = BitVec.allOnes w ∧ urem x 0 = x ∧
    sdiv x 0 = (if x.slt 0 then 1 else BitVec.allOnes w) ∧
    srem x 0 = x ∧ smod x 0 = x :=
  ⟨BitVec.smtUDiv_zero, BitVec.umod_zero, BitVec.smtSDiv_zero,
    BitVec.srem_zero, BitVec.smod_zero⟩

end SMT

theorem unsigned_agreement (x y : BitVec w) (hy : y ≠ 0#w) :
    Evaluator.udiv x y = SMT.udiv x y ∧ Evaluator.urem x y = SMT.urem x y := by
  simp [Evaluator.udiv, Evaluator.urem, SMT.udiv, SMT.urem, BitVec.smtUDiv, hy]

theorem signed_agreement (x y : BitVec w) (hy : y ≠ 0#w) :
    Evaluator.sdiv x y = SMT.sdiv x y ∧ Evaluator.srem x y = SMT.srem x y := by
  simp [Evaluator.sdiv, Evaluator.srem, SMT.sdiv, SMT.srem, hy]
  unfold BitVec.sdiv BitVec.smtSDiv
  cases x.msb <;> cases y.msb <;> simp [BitVec.smtUDiv, hy]
  all_goals rfl

theorem min_div_neg_one (hw : 0 < w) :
    Evaluator.sdiv (BitVec.intMin w) (-1#w) = BitVec.intMin w ∧
    SMT.sdiv (BitVec.intMin w) (-1#w) = BitVec.intMin w := by
  have hn : -1#w ≠ 0#w := mt BitVec.neg_one_eq_zero_iff.mp (Nat.ne_of_gt hw)
  rw [← (signed_agreement _ _ hn).1, and_self]
  simp only [Evaluator.sdiv, show -1#w ≠ 0 from hn, ↓reduceIte]
  exact BitVec.intMin_sdiv_neg_one

end Fission.Foundation
