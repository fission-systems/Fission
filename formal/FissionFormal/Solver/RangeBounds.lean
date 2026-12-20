import FissionFormal.Solver.RangeSpan
import FissionFormal.Solver.Masks

/-! Split unsigned pieces at the sign boundary before taking extrema. -/
namespace Fission.Solver.Word.Range
variable {w n : Nat} {r s : Range w} {x y : BitVec w}

def extend (n : Nat) (r : Range w) : Range n :=
  if h : w = n then h ▸ r else
  match r with
  | .empty => .empty
  | .interval l u => linear (l.setWidth n) (u.setWidth n)
  | _ => linear 0 ((BitVec.allOnes w).setWidth n)

theorem extend_sound (hx : r.contains x) (h : w ≤ n) :
    (extend n r).contains (x.setWidth n) := by
  unfold extend
  split
  · subst n
    simpa
  have := x.isLt
  cases r <;> simp only [contains] at hx
  all_goals apply linear_sound <;> simp [BitVec.toNat_setWidth_of_le h] <;> omega

def unsigned : Range w → Bounds
  | .interval l h => ⟨l.toNat, h.toNat⟩
  | _ => ⟨0, (2^w-1 : Nat)⟩

theorem unsigned_sound (hx : r.contains x) : r.unsigned.contains x.toNat := by
  have := x.isLt
  cases r <;> simp only [contains, unsigned, Bounds.contains] at * <;> omega

def signedParts (p : Piece w) : List Bounds :=
  let sign := 2^(w-1)
  let m : Int := (2^w : Nat)
  (if p.lo.toNat < sign then [⟨p.lo.toNat, min p.hi.toNat (sign-1)⟩] else []) ++
  (if sign ≤ p.hi.toNat then [⟨↑(max p.lo.toNat sign) - m, ↑p.hi.toNat - m⟩] else [])

def signedPieces (r : Range w) := r.pieces.flatMap signedParts

theorem signedPieces_sound (hx : r.contains x) :
    ∃ b ∈ r.signedPieces, b.contains x.toInt := by
  obtain ⟨p,hp,px⟩ := pieces_iff.mp hx
  unfold Piece.has at px
  rw [BitVec.toInt_eq_msb_cond, BitVec.msb_eq_decide]
  suffices ∃ b ∈ signedParts p, b.contains
      (if decide (2^(w-1) ≤ x.toNat) then ↑x.toNat - ↑(2^w : Nat) else ↑x.toNat) by
    obtain ⟨b,hb,h⟩ := this
    exact ⟨b, List.mem_flatMap.mpr ⟨p,hp,hb⟩, h⟩
  unfold signedParts
  by_cases h : 2^(w-1) ≤ x.toNat
  · have he : 2^(w-1) ≤ p.hi.toNat := by omega
    simp only [ite_eq_left he, decide_eq_true h, ↓reduceIte]
    exact ⟨_,List.mem_append.mpr (.inr (List.mem_singleton_self _)), by
      simp only [Bounds.contains]; omega⟩
  · have he : p.lo.toNat < 2^(w-1) := by omega
    simp only [ite_eq_left he, decide_eq_false h, Bool.false_eq_true, ↓reduceIte]
    exact ⟨_,List.mem_append.mpr (.inl (List.mem_singleton_self _)), by
      simp only [Bounds.contains]; omega⟩

def enclose (a b : Bounds) : Bounds := ⟨min a.lo b.lo, max a.hi b.hi⟩

theorem enclose_sound {bs : List Bounds} {b : Bounds} {z : Int}
    (hb : b ∈ bs) (hz : b.contains z) (d : Bounds) :
    (bs.foldr enclose d).contains z := by
  induction bs with
  | nil => contradiction
  | cons a bs ih =>
    rw [List.foldr_cons]
    rcases List.mem_cons.mp hb with h|h
    · subst b
      simp only [enclose, Bounds.contains] at *
      omega
    · specialize ih h
      simp only [enclose, Bounds.contains] at *
      omega

def signed (r : Range w) : Bounds :=
  let bs := r.signedPieces
  bs.foldr enclose (bs.headD ⟨0,0⟩)

theorem signed_sound (hx : r.contains x) : r.signed.contains x.toInt := by
  obtain ⟨_,hb,hz⟩ := signedPieces_sound hx
  exact enclose_sound hb hz _

def known (r : Range w) : Known w := ⟨Bits.top w, r.unsigned, r.signed⟩

theorem known_sound (hx : r.contains x) : r.known.contains x :=
  ⟨Bits.top_sound x, unsigned_sound hx, signed_sound hx⟩

def equality (ne : Bool) (r s : Range w) : Range 1 :=
  if r.disjoint s then point (BitVec.ofBool ne) else
  match r.singleton, s.singleton with
  | some a, some b => point ((if ne then Cmp.neq else Cmp.eq).eval a b)
  | _, _ => .full

theorem equality_sound (hx : r.contains x) (hy : s.contains y) (ne : Bool) :
    (equality ne r s).contains ((if ne then Cmp.neq else Cmp.eq).eval x y) := by
  unfold equality
  split
  · rename_i h
    have hne : x ≠ y := fun e => disjoint_sound h hx (e.symm ▸ hy)
    have hb : (x == y) = false := beq_eq_false_iff_ne.mpr hne
    cases ne <;> simp [Cmp.eval, bne, hb, point_sound]
  split
  · rename_i a b ha hb
    rw [singleton_sound hx ha, singleton_sound hy hb]
    exact point_sound _
  · trivial

def ordered (op : Cmp) (r s : Range w) : Range 1 :=
  match knownCompare op r.known s.known with
  | some b => point (BitVec.ofBool b)
  | none => .full

theorem ordered_sound (hx : r.contains x) (hy : s.contains y) (op : Cmp) :
    (ordered op r s).contains (op.eval x y) := by
  unfold ordered
  split
  · rename_i h
    rw [knownCompare_sound (known_sound hx) (known_sound hy) h]
    exact point_sound _
  · trivial

def compare (op : Cmp) (r s : Range w) : Range 1 :=
  match op with
  | .eq => equality false r s
  | .neq => equality true r s
  | _ => ordered op r s

theorem compare_sound (hx : r.contains x) (hy : s.contains y) (op : Cmp) :
    (compare op r s).contains (op.eval x y) := by
  cases op
  case eq => exact equality_sound hx hy false
  case neq => exact equality_sound hx hy true
  all_goals exact ordered_sound hx hy _

end Fission.Solver.Word.Range
