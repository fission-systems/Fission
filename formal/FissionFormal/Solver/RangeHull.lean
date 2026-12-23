import FissionFormal.Solver.Facts

/-! Circular intervals. Evaluate the gaps at the original starts, using
the furthest preceding end instead of mutating a sorted buffer. -/

namespace Fission.Solver.Word.Range
variable {w : Nat} {r s t : Range w} {x : BitVec w}

structure Piece (w : Nat) where
  lo : BitVec w
  hi : BitVec w

def Piece.has (p : Piece w) (x : BitVec w) :=
  p.lo.toNat ≤ x.toNat ∧ x.toNat ≤ p.hi.toNat

def pieces : Range w → List (Piece w)
  | .empty => []
  | .full => [⟨0, BitVec.allOnes w⟩]
  | .interval l h => [⟨l,h⟩]
  | .wrapped l h => [⟨0,h⟩, ⟨l,BitVec.allOnes w⟩]

theorem pieces_iff : r.contains x ↔ ∃ p ∈ r.pieces, p.has x := by
  have := x.isLt
  cases r <;> simp [pieces, contains, Piece.has] <;> omega

def point (x : BitVec w) : Range w := .interval x x

theorem point_sound (x : BitVec w) : (point x).contains x := by
  simp [point, contains]

def linear (l h : BitVec w) : Range w :=
  if l = 0 ∧ h = BitVec.allOnes w then .full else .interval l h

theorem linear_sound {l h : BitVec w} (hl : l.toNat ≤ x.toNat) (hh : x.toNat ≤ h.toNat) :
    (linear l h).contains x := by
  unfold linear
  split
  · trivial
  · exact ⟨hl,hh⟩

@[simp] theorem min_nat (a b : BitVec w) : (min a b).toNat = min a.toNat b.toNat := by
  simp only [BitVec.min_def, BitVec.le_def]
  split <;> omega

@[simp] theorem max_nat (a b : BitVec w) : (max a b).toNat = max a.toNat b.toNat := by
  simp only [BitVec.max_def, BitVec.le_def]
  split <;> omega

def lower (ps : List (Piece w)) := ps.foldr (fun p l => min p.lo l) (BitVec.allOnes w)
def upper (ps : List (Piece w)) := ps.foldr (fun p h => max p.hi h) (0 : BitVec w)

theorem enclosed {ps : List (Piece w)} {p : Piece w} (hp : p ∈ ps) :
    (lower ps).toNat ≤ p.lo.toNat ∧ p.hi.toNat ≤ (upper ps).toNat := by
  induction ps with
  | nil => contradiction
  | cons q ps ih =>
    simp only [lower, upper, List.foldr_cons, min_nat, max_nat] at *
    rcases List.mem_cons.mp hp with rfl | h
    · omega
    · have := ih h
      omega

/-- Score by the length of the omitted gap. Smaller ends break ties,
as in a left-to-right scan of the merged pieces. -/
structure Arc (w : Nat) where
  gap : Nat
  last : Nat
  result : Range w

def cut (ps : List (Piece w)) (l : BitVec w) : Arc w :=
  let h := upper (ps.filter fun p => p.lo < l)
  ⟨l.toNat - (h.toNat + 1), h.toNat, .wrapped l h⟩

theorem cut_sound {ps : List (Piece w)} {p : Piece w} (hp : p ∈ ps) (hx : p.has x)
    (l : BitVec w) : (cut ps l).result.contains x := by
  by_cases h : p.lo < l
  · exact Or.inr (Nat.le_trans hx.2 (enclosed (List.mem_filter.mpr
      ⟨hp, show decide (p.lo < l) = true from decide_eq_true h⟩)).2)
  · rw [BitVec.lt_def] at h
    exact Or.inl (Nat.le_trans (Nat.le_of_not_gt h) hx.1)

def better (a b : Arc w) : Arc w :=
  if a.gap > b.gap ∨ (a.gap = b.gap ∧ 0 < a.gap ∧ a.last < b.last) then a else b

def scan (ps : List (Piece w)) (base : Arc w) : List (Piece w) → Arc w
  | [] => base
  | p :: rest =>
    let best := scan ps base rest
    if p.lo = lower ps then best else better (cut ps p.lo) best

theorem scan_sound {ps : List (Piece w)} {p : Piece w} (hp : p ∈ ps) (hx : p.has x)
    {base : Arc w} (hb : base.result.contains x) (rest : List (Piece w)) :
    (scan ps base rest).result.contains x := by
  induction rest with
  | nil => exact hb
  | cons q rest ih =>
    simp only [scan, better]
    split
    · exact ih
    · split
      · exact cut_sound hp hx _
      · exact ih

def hull (ps : List (Piece w)) : Range w :=
  if ps.isEmpty then .empty
  else
    let l := lower ps
    let h := upper ps
    let base := Arc.mk (2^w + l.toNat - (h.toNat + 1)) h.toNat (linear l h)
    (scan ps base ps).result

theorem hull_sound {ps : List (Piece w)} {p : Piece w} (hp : p ∈ ps) (hx : p.has x) :
    (hull ps).contains x := by
  unfold hull
  split
  · rename_i he
    simp at he
    subst ps
    contradiction
  · obtain ⟨hl,hh⟩ := enclosed hp
    exact scan_sound hp hx (base := ⟨_,_,_⟩)
      (linear_sound (Nat.le_trans hl hx.1) (Nat.le_trans hx.2 hh)) _

def union (r s : Range w) := hull (r.pieces ++ s.pieces)

theorem union_sound (h : r.contains x ∨ s.contains x) : (r.union s).contains x := by
  simp only [pieces_iff] at h
  rcases h with ⟨p,hp,hx⟩ | ⟨p,hp,hx⟩
  · exact hull_sound (List.mem_append.mpr (.inl hp)) hx
  · exact hull_sound (List.mem_append.mpr (.inr hp)) hx

def disjoint (r s : Range w) : Bool :=
  r.pieces.all fun p => s.pieces.all fun q => p.hi < q.lo || q.hi < p.lo

theorem disjoint_sound (h : r.disjoint s) (hr : r.contains x) (hs : s.contains x) : False := by
  obtain ⟨p,hp,hx⟩ := pieces_iff.mp hr
  obtain ⟨q,hq,hy⟩ := pieces_iff.mp hs
  simp only [disjoint, List.all_eq_true, Bool.or_eq_true, decide_eq_true_eq, BitVec.lt_def] at h
  specialize h p hp q hq
  unfold Piece.has at *
  omega

def subset (r s : Range w) : Bool :=
  r.pieces.all fun p => s.pieces.any fun q => q.lo ≤ p.lo && p.hi ≤ q.hi

theorem subset_sound (h : r.subset s) (hr : r.contains x) : s.contains x := by
  obtain ⟨p,hp,hx⟩ := pieces_iff.mp hr
  simp only [subset, List.all_eq_true, List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq,
    BitVec.le_def] at h
  obtain ⟨q,hq,hl,hh⟩ := h p hp
  exact pieces_iff.mpr ⟨q,hq,Nat.le_trans hl hx.1,Nat.le_trans hx.2 hh⟩

def overlaps (r s : Range w) : List (Piece w) :=
  r.pieces.flatMap fun p => s.pieces.filterMap fun q =>
    let l := max p.lo q.lo
    let h := min p.hi q.hi
    if l ≤ h then some ⟨l,h⟩ else none

theorem overlap_sound (hr : r.contains x) (hs : s.contains x) :
    (hull (overlaps r s)).contains x := by
  obtain ⟨p,hp,hx⟩ := pieces_iff.mp hr
  obtain ⟨q,hq,hy⟩ := pieces_iff.mp hs
  unfold Piece.has at *
  apply hull_sound (p := ⟨max p.lo q.lo, min p.hi q.hi⟩)
  · refine List.mem_flatMap.mpr ⟨p,hp,List.mem_filterMap.mpr ⟨q,hq,?_⟩⟩
    simp [BitVec.le_def]
    omega
  · simp [Piece.has]
    omega

def intersect (r s : Range w) : Option (Range w) :=
  let t := hull (overlaps r s)
  if t.subset r && t.subset s then some t else none

theorem intersect_exact (h : r.intersect s = some t) :
    t.contains x ↔ r.contains x ∧ s.contains x := by
  simp only [intersect, Bool.and_eq_true] at h
  split at h
  · rename_i ht
    cases h
    exact ⟨fun hx => ⟨subset_sound ht.1 hx, subset_sound ht.2 hx⟩,
      fun hx => overlap_sound hx.1 hx.2⟩
  · contradiction

end Fission.Solver.Word.Range
