import FissionFormal.Solver.Binary

/-! Bridge the scalar folds to host words after const_value masking.
Signed arithmetic uses mathematical integers with explicit truncation.
These equations do not model compiler lowering or prove Rust refinement. -/

namespace Fission.Solver.Word
open Foundation
variable {w : Nat}

def signed (w : Nat) (x : Raw) : Int :=
  if 2 * (masked w x).toNat < 2^w then (masked w x).toNat
  else ((masked w x).toNat : Int) - ↑(2^w : Nat)

theorem signed_eq (hw : w ≤ 64) (x : Raw) :
    signed w x = (x.setWidth w).toInt := by
  rw [signed, interpret, masked_toNat hw, BitVec.toNat_setWidth]

def hostCompare (op : Cmp) (w : Nat) (x y : Raw) : BitVec 1 :=
  let a := (masked w x).toNat
  let b := (masked w y).toNat
  BitVec.ofBool <| match op with
  | .eq => decide (a = b)
  | .neq => decide (a ≠ b)
  | .ult => decide (a < b)
  | .ule => decide (a ≤ b)
  | .slt => decide (signed w x < signed w y)
  | .sle => decide (signed w x ≤ signed w y)
  | .sgt => decide (signed w x > signed w y)

theorem hostCompare_sound (op : Cmp) (hw : w ≤ 64) (x y : Raw) :
    hostCompare op w x y = op.eval (x.setWidth w) (y.setWidth w) := by
  cases op <;> simp [hostCompare, Cmp.eval, signed_eq hw, masked_toNat hw,
    BitVec.slt_eq_decide, BitVec.sle_eq_decide, BitVec.ult_eq_decide_lt,
    BitVec.ule_eq_decide_le, BitVec.lt_def, BitVec.le_def, BitVec.toNat_setWidth]
  all_goals
    simp [← BitVec.toNat_setWidth, BitVec.toNat_inj]
    by_cases h : x.setWidth w = y.setWidth w
    · simp [h]
    · simp [h, bne_iff_ne.mpr h, beq_eq_false_iff_ne.mpr h]

def hostFold (op : Bin) (w : Nat) (x y : Raw) : Option (BitVec w) :=
  let a := masked w x
  let b := masked w y
  let n := b.toNat
  let cut := fun z : Raw => (masked w z).setWidth w
  match op with
  | .add => some (cut (a + b))
  | .sub => some (cut (a - b))
  | .mul => some (cut (a * b))
  | .band => some (cut (a &&& b))
  | .bor => some (cut (a ||| b))
  | .xor => some (cut (a ^^^ b))
  | .shl => some (if w ≤ n then 0 else cut (a <<< n))
  | .lshr => some (if w ≤ n then 0 else cut (a >>> n))
  | .ashr =>
    some (if w ≤ n then (if signed w x < 0 then BitVec.allOnes w else 0)
      else BitVec.ofInt w (signed w x >>> n))
  | _ => none

theorem hostFold_sound {op : Bin} {x y : Raw} {z : BitVec w} (hw : w ≤ 64)
    (h : hostFold op w x y = some z) :
    z = op.eval (x.setWidth w) (y.setWidth w) := by
  have hn : (masked w y).toNat = (y.setWidth w).toNat := by
    rw [masked_toNat hw, BitVec.toNat_setWidth]
  cases op <;> simp only [hostFold, Option.some.injEq] at h <;> try contradiction
  all_goals subst z
  case add => rw [(wrap_arithmetic hw _ _).1, masked_low hw, masked_low hw]; rfl
  case sub => rw [(wrap_arithmetic hw _ _).2.1, masked_low hw, masked_low hw]; rfl
  case mul => rw [(wrap_arithmetic hw _ _).2.2, masked_low hw, masked_low hw]; rfl
  case band => rw [masked_low hw, BitVec.setWidth_and, masked_low hw, masked_low hw]; rfl
  case bor => rw [masked_low hw, BitVec.setWidth_or, masked_low hw, masked_low hw]; rfl
  case xor => rw [masked_low hw, BitVec.setWidth_xor, masked_low hw, masked_low hw]; rfl
  case shl =>
    rw [hn, Bin.eval]
    split
    next h => exact (BitVec.shiftLeft_eq_zero h).symm
    · rw [masked_low hw, BitVec.setWidth_shiftLeft_of_le hw, masked_low hw]
  case lshr =>
    rw [hn, Bin.eval]
    split
    next h => exact (BitVec.ushiftRight_eq_zero h).symm
    · have ha : masked w x = (x.setWidth w).setWidth 64 := by
        apply BitVec.eq_of_toNat_eq
        rw [masked_toNat hw, BitVec.toNat_setWidth_of_le hw, BitVec.toNat_setWidth]
      rw [masked_low hw, ha, ← BitVec.setWidth_ushiftRight hw,
        BitVec.setWidth_setWidth_of_le _ hw, BitVec.setWidth_eq]
  case ashr =>
    rw [hn, signed_eq hw, Bin.eval]
    split
    next h =>
      rw [(overshift _ h).2.2, BitVec.msb_eq_toInt]
      simp
    · exact BitVec.sshiftRight_eq.symm

end Fission.Solver.Word
