import FissionFormal.Solver.Facts

/-! Pointwise mask order and the bounds consumed by Known Bits folds.
Width is in the type. A contradictory pair represents the empty set.
Rust rejects such pairs at construction and on refinement. -/

namespace Fission.Solver.Word.Bits

variable {w u v : Nat} {a b c : Bits w} {x y : BitVec w}

def top (w : Nat) : Bits w := ⟨0, 0⟩
def exactBits (x : BitVec w) : Bits w := ⟨~~~x, x⟩
def consistent (a : Bits w) : Prop := a.zeros &&& a.ones = 0

theorem top_sound (x : BitVec w) : (top w).contains x := by
  simp [contains, top]

theorem exact_sound (x : BitVec w) : (exactBits x).contains x := by
  simp [contains, exactBits]

theorem consistent_iff : a.consistent ↔ ∃ x, a.contains x := by
  constructor
  · intro h
    refine ⟨a.ones, fun i hi => ?_⟩
    have := congrArg (fun z : BitVec w => z[i]) h
    simp at this
    grind
  · rintro ⟨z,h⟩
    apply BitVec.eq_of_getElem_eq
    intro i hi
    specialize h i hi
    simp
    grind

/-- More precise masks keep every constraint in the less precise masks. -/
def Refines (a b : Bits w) : Prop :=
  ∀ i (hi : i < w), (b.zeros[i] = true → a.zeros[i] = true) ∧
    (b.ones[i] = true → a.ones[i] = true)

theorem Refines.weaken (h : a.Refines b) (hx : a.contains x) : b.contains x := by
  intro i hi
  exact ⟨(hx i hi).1 ∘ (h i hi).1, (hx i hi).2 ∘ (h i hi).2⟩

def join (a b : Bits w) : Bits w := ⟨a.zeros &&& b.zeros, a.ones &&& b.ones⟩
def meet (a b : Bits w) : Bits w := ⟨a.zeros ||| b.zeros, a.ones ||| b.ones⟩

theorem join_least : (a.join b).Refines c ↔ a.Refines c ∧ b.Refines c := by
  simp [Refines, join]
  grind

theorem join_sound (h : a.contains x ∨ b.contains x) : (a.join b).contains x := by
  intro i hi
  simp [join]
  rcases h with h | h <;> specialize h i hi <;> grind

theorem meet_iff : (a.meet b).contains x ↔ a.contains x ∧ b.contains x := by
  simp [contains, meet]
  grind

def refine (a b : Bits w) : Option (Bits w) :=
  if (a.meet b).zeros &&& (a.meet b).ones = 0 then some (a.meet b) else none

theorem refine_none : a.refine b = none ↔ ¬ ∃ x, a.contains x ∧ b.contains x := by
  simp only [← meet_iff, ← consistent_iff, consistent, refine]
  split <;> simp_all

theorem refine_some (h : a.contains x) (k : b.contains x) :
    a.refine b = some (a.meet b) ∧ (a.meet b).contains x := by
  have hm := meet_iff.mpr ⟨h,k⟩
  exact ⟨ite_eq_left (consistent_iff.mpr ⟨x,hm⟩), hm⟩

def band (a b : Bits w) : Bits w := ⟨a.zeros ||| b.zeros, a.ones &&& b.ones⟩
def bor (a b : Bits w) : Bits w := ⟨a.zeros &&& b.zeros, a.ones ||| b.ones⟩
def bxor (a b : Bits w) : Bits w :=
  ⟨(a.zeros &&& b.zeros) ||| (a.ones &&& b.ones),
   (a.zeros &&& b.ones) ||| (a.ones &&& b.zeros)⟩

theorem logic_sound (hx : a.contains x) (hy : b.contains y) :
    (a.band b).contains (x &&& y) ∧ (a.bor b).contains (x ||| y) ∧
    (a.bxor b).contains (x ^^^ y) := by
  refine ⟨?_, ?_, ?_⟩ <;> intro i hi <;> specialize hx i hi <;> specialize hy i hi <;>
    simp [band, bor, bxor] <;> grind

theorem logic_mono {a' b' : Bits w} (ha : a.Refines a') (hb : b.Refines b') :
    (a.join b).Refines (a'.join b') ∧ (a.meet b).Refines (a'.meet b') ∧
    (a.band b).Refines (a'.band b') ∧ (a.bor b).Refines (a'.bor b') ∧
    (a.bxor b).Refines (a'.bxor b') := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩ <;> intro i hi <;> specialize ha i hi <;>
    specialize hb i hi <;> simp [band, bor, bxor, join, meet] <;> grind

theorem point (h : a.contains x) (i : Nat) :
    (a.zeros.getLsbD i = true → x.getLsbD i = false) ∧
    (a.ones.getLsbD i = true → x.getLsbD i = true) := by
  by_cases hi : i < w
  · simp only [BitVec.getLsbD_eq_getElem hi]
    exact h i hi
  · simp [BitVec.getLsbD_of_ge _ _ (Nat.le_of_not_gt hi)]

def extend (n : Nat) (a : Bits w) : Bits n :=
  ⟨~~~((~~~a.zeros).setWidth n), a.ones.setWidth n⟩
def slice (a : Bits w) (i n : Nat) : Bits n :=
  ⟨a.zeros.extractLsb' i n, a.ones.extractLsb' i n⟩
def append (a : Bits u) (b : Bits v) : Bits (u+v) :=
  ⟨a.zeros ++ b.zeros, a.ones ++ b.ones⟩

theorem extend_sound (h : a.contains x) (n : Nat) :
    (extend n a).contains (x.setWidth n) := by
  intro i hi
  simp only [extend, BitVec.getElem_not, BitVec.getElem_setWidth]
  by_cases hw : i < w
  · simp [BitVec.getLsbD_eq_getElem hw]
    exact h i hw
  · simp [BitVec.getLsbD_of_ge _ _ (Nat.le_of_not_gt hw)]

theorem slice_sound (h : a.contains x) (i n : Nat) :
    (a.slice i n).contains (x.extractLsb' i n) := by
  intro j hj
  simp only [slice, BitVec.getElem_extractLsb']
  exact point h _

theorem append_sound {a : Bits u} {b : Bits v} {x : BitVec u} {y : BitVec v}
    (hx : a.contains x) (hy : b.contains y) : (a.append b).contains (x ++ y) := by
  intro i hi
  simp only [append, BitVec.getElem_append]
  split
  · exact hy _ _
  · exact hx _ _


def left (a : Bits w) (n : Nat) : Bits w :=
  ⟨~~~((~~~a.zeros) <<< n), a.ones <<< n⟩
def right (a : Bits w) (n : Nat) : Bits w :=
  ⟨~~~((~~~a.zeros) >>> n), a.ones >>> n⟩
def arithmetic (a : Bits w) (n : Nat) : Bits w :=
  ⟨a.zeros.sshiftRight n, a.ones.sshiftRight n⟩

theorem shift_sound (h : a.contains x) (n : Nat) :
    (a.left n).contains (x <<< n) ∧ (a.right n).contains (x >>> n) ∧
    (a.arithmetic n).contains (x.sshiftRight n) := by
  refine ⟨?_, ?_, ?_⟩ <;> intro i hi
  · specialize h (i - n) (by omega)
    simp only [left, BitVec.getElem_not, BitVec.getElem_shiftLeft]
    grind
  · simp only [right, BitVec.getElem_not, BitVec.getElem_ushiftRight]
    by_cases hw : n+i < w
    · simp [BitVec.getLsbD_eq_getElem hw]
      exact h _ hw
    · simp [BitVec.getLsbD_of_ge _ _ (Nat.le_of_not_gt hw)]
  · simp only [arithmetic, BitVec.getElem_sshiftRight, BitVec.msb_eq_getLsbD_last]
    split
    · exact h _ _
    · exact point h _

theorem unsigned_sound (h : a.contains x) :
    a.ones.toNat ≤ x.toNat ∧ x.toNat ≤ (~~~a.zeros).toNat := by
  constructor <;> apply Nat.le_of_testBit <;> intro i <;> simp only [BitVec.testBit_toNat]
  · exact (point h i).2
  · by_cases hi : i < w
    · specialize h i hi
      simp only [BitVec.getLsbD_eq_getElem hi, BitVec.getElem_not]
      grind
    · simp [BitVec.getLsbD_of_ge _ _ (Nat.le_of_not_gt hi)]

/-- The sign bit contributes -2^(w-1). Unknown signs allow both choices. -/
def bounds (a : Bits w) : Known w :=
  let n := w - 1
  let low := (a.ones.setWidth n).toNat
  let high := ((~~~a.zeros).setWidth n).toNat
  ⟨a, ⟨a.ones.toNat, (~~~a.zeros).toNat⟩,
    ⟨(low : Int) - (if a.zeros.msb then 0 else (2^n : Nat)),
     (high : Int) - (if a.ones.msb then (2^n : Nat) else 0)⟩⟩

theorem signed_split (x : BitVec (w+1)) :
    x.toInt = ((x.setWidth w).toNat : Int) - (if x.msb then (2^w : Nat) else 0) := by
  have h := x.isLt
  rw [Nat.pow_succ] at h
  rw [BitVec.toInt_eq_msb_cond, BitVec.toNat_setWidth, Nat.pow_succ,
    BitVec.msb_eq_decide, Nat.add_sub_cancel]
  by_cases he : 2^w ≤ x.toNat
  · rw [Nat.mod_eq_sub_mod he, Nat.mod_eq_of_lt (by omega : x.toNat - 2^w < 2^w)]
    simp only [he, decide_true, ite_true]
    omega
  · rw [Nat.mod_eq_of_lt (by omega : x.toNat < 2^w)]
    simp [he]

theorem bounds_sound (h : a.contains x) (hw : 0 < w) : a.bounds.contains x := by
  obtain ⟨lo,hi⟩ := unsigned_sound h
  refine ⟨h, ⟨Int.ofNat_le.mpr lo, Int.ofNat_le.mpr hi⟩, ?_⟩
  cases w with
  | zero => contradiction
  | succ n =>
    have low := unsigned_sound (extend_sound h n)
    simp only [extend, BitVec.not_not] at low
    have sign := point h n
    simp only [bounds, Bounds.contains, signed_split, BitVec.msb_eq_getLsbD_last,
      Nat.add_sub_cancel]
    repeat
      split
    all_goals grind

end Fission.Solver.Word.Bits
