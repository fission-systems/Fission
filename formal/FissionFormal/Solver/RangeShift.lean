import FissionFormal.Solver.RangeBounds

namespace Fission.Solver.Word.Range
variable {w : Nat} {r s : Range w} {x y : BitVec w}

def shl (r : Range w) (n : Nat) : Range w :=
  if w ≤ n then point 0 else
  collect r.pieces fun p => span w (p.lo.toNat <<< n : Nat) (p.hi.toNat <<< n : Nat)

theorem shl_sound (hx : r.contains x) (n : Nat) : (r.shl n).contains (x <<< n) := by
  unfold shl
  split
  · rw [BitVec.shiftLeft_eq_zero ‹_›]
    exact point_sound _
  obtain ⟨p,hp,px⟩ := pieces_iff.mp hx
  apply collect_sound hp
  have he : x <<< n = BitVec.ofInt w (x.toNat <<< n : Nat) := by
    rw [BitVec.ofInt_natCast]
    apply BitVec.eq_of_toNat_eq
    rw [BitVec.toNat_shiftLeft, BitVec.toNat_ofNat]
  rw [he]
  simp only [Nat.shiftLeft_eq]
  exact span_sound w (Int.ofNat_le.mpr (Nat.mul_le_mul_right _ px.1))
    (Int.ofNat_le.mpr (Nat.mul_le_mul_right _ px.2))

def lshr (r : Range w) (n : Nat) := if w ≤ n then point 0 else r.extract n w

theorem lshr_sound (hx : r.contains x) (n : Nat) : (r.lshr n).contains (x >>> n) := by
  unfold lshr
  split
  · rw [BitVec.ushiftRight_eq_zero ‹_›]
    exact point_sound _
  simpa only [← BitVec.setWidth_ushiftRight_eq_extractLsb, BitVec.setWidth_eq]
    using extract_sound hx n w

def signFill : Range w → Range w
  | .empty => .empty
  | .interval l h =>
    if 2^(w-1) ≤ l.toNat then point (BitVec.allOnes w)
    else if l = 0 ∧ h.toNat < 2^(w-1) then point 0 else .full
  | _ => .full

theorem signFill_sound (hx : r.contains x) {n : Nat} (hn : w ≤ n) :
    r.signFill.contains (x.sshiftRight n) := by
  have bit (i : Nat) (hi : i < w) :
      (x.sshiftRight n)[i] = decide (2^(w-1) ≤ x.toNat) := by
    rw [BitVec.getElem_sshiftRight, BitVec.msb_eq_decide, dite_eq_right (by omega)]
  cases r <;> simp only [contains] at hx <;> simp only [signFill]
  case interval =>
    split
    · suffices x.sshiftRight n = BitVec.allOnes w by rw [this]; exact point_sound _
      apply BitVec.eq_of_getElem_eq
      intro i hi
      simp [bit i hi, show 2^(w-1) ≤ x.toNat by omega]
    split
    · suffices x.sshiftRight n = 0 by rw [this]; exact point_sound _
      apply BitVec.eq_of_getElem_eq
      intro i hi
      simp [bit i hi, show ¬2^(w-1) ≤ x.toNat by omega]
    trivial
  all_goals trivial

def ashr (r : Range w) (n : Nat) : Range w :=
  if w ≤ n then r.signFill else
  collect r.signedPieces fun b => span w (b.lo >>> n) (b.hi >>> n)

theorem ashr_sound (hx : r.contains x) (n : Nat) :
    (r.ashr n).contains (x.sshiftRight n) := by
  unfold ashr
  split
  · exact signFill_sound hx ‹_›
  obtain ⟨b,hb,px⟩ := signedPieces_sound hx
  apply collect_sound hb
  rw [BitVec.sshiftRight_eq]
  simp only [Int.shiftRight_eq_div_pow]
  have h : (0 : Int) < ↑(2^n : Nat) := by have := Nat.two_pow_pos n; omega
  exact span_sound w (Int.ediv_le_ediv h px.1) (Int.ediv_le_ediv h px.2)

def shift (f : Range w → Nat → Range w) (r s : Range w) : Range w :=
  match s.singleton with
  | some n => f r n.toNat
  | none => if r.singleton = some 0 then point 0 else .full

theorem shift_sound (hx : r.contains x) (hy : s.contains y)
    {f : Range w → Nat → Range w} (g : BitVec w → Nat → BitVec w)
    (step : ∀ n, (f r n).contains (g x n)) (zero : ∀ n, g 0 n = 0) :
    (shift f r s).contains (g x y.toNat) := by
  unfold shift
  split
  · rename_i h
    rw [singleton_sound hy h]
    exact step _
  split
  · rename_i h
    rw [singleton_sound hx h, zero]
    exact point_sound _
  trivial

end Fission.Solver.Word.Range
