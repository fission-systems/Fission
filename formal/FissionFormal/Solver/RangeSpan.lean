import FissionFormal.Solver.RangeHull

/-! Project integer spans into a word. Euclidean division handles
negative differences and unsigned intermediates in one argument. -/

namespace Fission.Solver.Word.Range
variable {w u v : Nat} {r : Range u} {s : Range v} {x : BitVec u} {y : BitVec v}

def span (w : Nat) (l h : Int) : Range w :=
  let m : Int := (2^w : Nat)
  if m ≤ h-l+1 then .full
  else if l/m = h/m then linear (BitVec.ofInt w l) (BitVec.ofInt w h)
  else .wrapped (BitVec.ofInt w l) (BitVec.ofInt w h)

theorem residues {l h z m : Int} (hm : 0 < m) (hl : l ≤ z) (hh : z ≤ h)
    (short : h-l+1 < m) :
    (l/m = h/m → l%m ≤ z%m ∧ z%m ≤ h%m) ∧ (l%m ≤ z%m ∨ z%m ≤ h%m) := by
  have h₁ := Int.ediv_le_ediv hm hl
  have h₂ := Int.ediv_le_ediv hm hh
  have lo := Int.emod_add_mul_ediv l m
  have mid := Int.emod_add_mul_ediv z m
  have hi := Int.emod_add_mul_ediv h m
  have left (e : l/m = z/m) : l%m ≤ z%m := by rw [e] at lo; omega
  have right (e : z/m = h/m) : z%m ≤ h%m := by rw [e] at mid; omega
  refine ⟨fun _ => ⟨left (by omega), right (by omega)⟩, ?_⟩
  by_cases e : l/m = z/m
  · exact .inl (left e)
  by_cases f : z/m = h/m
  · exact .inr (right f)
  have gap := Int.mul_le_mul_of_nonneg_left (by omega : l/m + 2 ≤ h/m) (by omega : 0 ≤ m)
  rw [Int.mul_add] at gap
  have := Int.emod_lt_of_pos l hm
  have := Int.emod_nonneg h (by omega : m ≠ 0)
  omega

theorem span_sound (w : Nat) {l h z : Int} (hl : l ≤ z) (hh : z ≤ h) :
    (span w l h).contains (BitVec.ofInt w z) := by
  simp only [span]
  split
  · trivial
  rename_i hn
  have hp := Nat.two_pow_pos w
  obtain ⟨both,one⟩ := residues (m := ↑(2^w : Nat)) (by omega) hl hh (by omega)
  split
  · rename_i he
    specialize both he
    apply linear_sound <;> simp only [BitVec.toNat_ofInt] <;> omega
  · simp only [contains, BitVec.toNat_ofInt]
    omega

/-- Mapping pieces does not require the result to stay contiguous. -/
def collect {α : Type} (xs : List α) (f : α → Range w) :=
  hull (xs.flatMap fun p => (f p).pieces)

theorem collect_sound {α : Type} {xs : List α} {f : α → Range w} {p : α} {z : BitVec w}
    (hp : p ∈ xs) (hx : (f p).contains z) : (collect xs f).contains z := by
  obtain ⟨q,hq,hz⟩ := pieces_iff.mp hx
  exact hull_sound (List.mem_flatMap.mpr ⟨p,hp,hq⟩) hz

def pairs (r : Range u) (s : Range v) (f : Piece u → Piece v → Range w) :=
  hull (r.pieces.flatMap fun p => s.pieces.flatMap fun q => (f p q).pieces)

theorem pairs_sound {f : Piece u → Piece v → Range w} {z : BitVec w}
    (hx : r.contains x) (hy : s.contains y)
    (step : ∀ p q, p.has x → q.has y → (f p q).contains z) : (pairs r s f).contains z := by
  obtain ⟨p,hp,px⟩ := pieces_iff.mp hx
  obtain ⟨q,hq,qy⟩ := pieces_iff.mp hy
  obtain ⟨t,ht,tz⟩ := pieces_iff.mp (step p q px qy)
  exact hull_sound (List.mem_flatMap.mpr ⟨p,hp,List.mem_flatMap.mpr ⟨q,hq,ht⟩⟩) tz

def add (r s : Range w) := pairs r s fun p q =>
  span w (p.lo.toNat + q.lo.toNat : Nat) (p.hi.toNat + q.hi.toNat : Nat)
def sub (r s : Range w) := pairs r s fun p q =>
  span w ((p.lo.toNat : Int) - q.hi.toNat) ((p.hi.toNat : Int) - q.lo.toNat)
def mul (r s : Range w) := pairs r s fun p q =>
  span w (p.lo.toNat * q.lo.toNat : Nat) (p.hi.toNat * q.hi.toNat : Nat)

section
variable {r s : Range w} {x y : BitVec w}

theorem add_sound (hx : r.contains x) (hy : s.contains y) :
    (r.add s).contains (x + y) := by
  apply pairs_sound hx hy
  intro p q px qy
  have h := span_sound w (Int.ofNat_le.mpr (Nat.add_le_add px.1 qy.1))
    (Int.ofNat_le.mpr (Nat.add_le_add px.2 qy.2))
  simpa only [Int.natCast_add, BitVec.ofInt_add, BitVec.ofInt_natCast,
    BitVec.ofNat_toNat, BitVec.setWidth_eq] using h

theorem sub_sound (hx : r.contains x) (hy : s.contains y) :
    (r.sub s).contains (x - y) := by
  apply pairs_sound hx hy
  intro p q px qy
  unfold Piece.has at *
  have h := span_sound w (l := (p.lo.toNat : Int) - q.hi.toNat)
    (h := (p.hi.toNat : Int) - q.lo.toNat) (z := (x.toNat : Int) - y.toNat) (by omega) (by omega)
  rw [show (x.toNat : Int) - y.toNat = x.toNat + -(y.toNat : Int) by omega,
    BitVec.ofInt_add, BitVec.ofInt_neg, BitVec.ofInt_natCast, BitVec.ofInt_natCast,
    BitVec.ofNat_toNat, BitVec.ofNat_toNat, BitVec.setWidth_eq, BitVec.setWidth_eq,
    ← BitVec.sub_eq_add_neg] at h
  exact h

theorem mul_sound (hx : r.contains x) (hy : s.contains y) :
    (r.mul s).contains (x * y) := by
  apply pairs_sound hx hy
  intro p q px qy
  have h := span_sound w (Int.ofNat_le.mpr (Nat.mul_le_mul px.1 qy.1))
    (Int.ofNat_le.mpr (Nat.mul_le_mul px.2 qy.2))
  simpa only [Int.natCast_mul, BitVec.ofInt_mul, BitVec.ofInt_natCast,
    BitVec.ofNat_toNat, BitVec.setWidth_eq] using h
end

def concat (r : Range u) (s : Range v) := pairs r s fun p q =>
  span (u+v) (2^v * p.lo.toNat + q.lo.toNat : Nat) (2^v * p.hi.toNat + q.hi.toNat : Nat)

theorem append_nat (x : BitVec u) (y : BitVec v) :
    (x ++ y).toNat = 2^v * x.toNat + y.toNat := by
  rw [BitVec.toNat_append]
  apply Nat.eq_of_testBit_eq
  intro i
  rw [Nat.testBit_or, Nat.testBit_shiftLeft, Nat.testBit_two_pow_mul_add _ y.isLt]
  by_cases h : i < v
  · simp [h, Nat.not_le_of_lt h]
  · have hi := Nat.le_of_not_gt h
    have := Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le y.isLt
      (Nat.pow_le_pow_right (by decide : 0 < 2) hi))
    simp [hi, this]

theorem concat_sound (hx : r.contains x) (hy : s.contains y) :
    (r.concat s).contains (x ++ y) := by
  apply pairs_sound hx hy
  intro p q px qy
  have h := span_sound (u+v)
    (Int.ofNat_le.mpr (Nat.add_le_add (Nat.mul_le_mul_left (2^v) px.1) qy.1))
    (Int.ofNat_le.mpr (Nat.add_le_add (Nat.mul_le_mul_left (2^v) px.2) qy.2))
  rw [← append_nat x y, BitVec.ofInt_natCast, BitVec.ofNat_toNat, BitVec.setWidth_eq] at h
  exact h

def extract (r : Range w) (i n : Nat) := collect r.pieces fun p =>
  span n (p.lo.toNat >>> i : Nat) (p.hi.toNat >>> i : Nat)

theorem extract_sound (hx : r.contains x) (i n : Nat) :
    (r.extract i n).contains (x.extractLsb' i n) := by
  obtain ⟨p,hp,px⟩ := pieces_iff.mp hx
  apply collect_sound hp
  rw [← BitVec.setWidth_ushiftRight_eq_extractLsb, ← BitVec.ofNat_toNat,
    BitVec.toNat_ushiftRight, ← BitVec.ofInt_natCast]
  simp only [Nat.shiftRight_eq_div_pow]
  exact span_sound n (Int.ofNat_le.mpr (Nat.div_le_div_right px.1))
    (Int.ofNat_le.mpr (Nat.div_le_div_right px.2))

end Fission.Solver.Word.Range
