import FissionFormal.Solver.RangeBounds
import FissionFormal.Solver.KnownBits

/-! One reduced-product round, including the conservative fallback when
a nonempty intersection cannot be represented by a single circular interval. -/
namespace Fission.Solver.Word.Range
variable {w : Nat} {a : Bits w} {r s : Range w} {x : BitVec w}

def fromBits (a : Bits w) := linear a.ones (~~~a.zeros)

theorem fromBits_sound (ha : a.contains x) : (fromBits a).contains x :=
  linear_sound (Bits.unsigned_sound ha).1 (Bits.unsigned_sound ha).2

/-- Bit i alternates between adjacent blocks of length 2^i. -/
def possible (p : Piece w) (i : Nat) (b : Bool) : Bool :=
  if p.lo.toNat / 2^i = p.hi.toNat / 2^i then p.lo.toNat.testBit i == b else true

theorem possible_sound {p : Piece w} (hp : p.has x) (i : Nat) :
    possible p i (x.toNat.testBit i) := by
  unfold possible
  split
  · have l := Nat.div_le_div_right (c := 2^i) hp.1
    have h := Nat.div_le_div_right (c := 2^i) hp.2
    simp only [Nat.testBit_eq_decide_div_mod_eq, show p.lo.toNat / 2^i = x.toNat / 2^i by omega,
      beq_self_eq_true]
  · rfl

def toBits (r : Range w) : Bits w :=
  let exclude := fun b i => !(r.pieces.any fun p => possible p i b)
  ⟨Bits.pack (exclude true) w, Bits.pack (exclude false) w⟩

theorem toBits_sound (hx : r.contains x) : r.toBits.contains x := by
  obtain ⟨p,hp,px⟩ := pieces_iff.mp hx
  intro i hi
  have h : (r.pieces.any fun q => possible q i (x.toNat.testBit i)) = true :=
    List.any_eq_true.mpr ⟨p,hp,possible_sound px i⟩
  simp only [toBits, Bits.pack_bit, BitVec.getElem_eq_testBit_toNat x]
  cases e : x.toNat.testBit i <;> rw [e] at h <;> simp [h]

def narrow (r s : Range w) : Range w :=
  match r.intersect s with
  | some .empty | none => r
  | some t => t

theorem narrow_le (h : (r.narrow s).contains x) : r.contains x := by
  unfold narrow at h
  split at h
  · exact h
  · exact h
  · exact (intersect_exact ‹_› |>.mp h).1

theorem narrow_sound (hr : r.contains x) (hs : s.contains x) :
    (r.narrow s).contains x := by
  unfold narrow
  split
  · exact hr
  · exact hr
  · exact (intersect_exact ‹_›).mpr ⟨hr,hs⟩

end Fission.Solver.Word.Range

namespace Fission.Solver.Word

structure Product (w : Nat) where
  bits : Bits w
  range : Range w

namespace Product
variable {w : Nat} {p : Product w} {x : BitVec w}

def contains (p : Product w) (x : BitVec w) := p.bits.contains x ∧ p.range.contains x

def reduce (p : Product w) : Product w :=
  let k := (p.bits.refine p.range.toBits).getD p.bits
  ⟨k, p.range.narrow (Range.fromBits k)⟩

theorem reduce_sound (h : p.contains x) : p.reduce.contains x := by
  obtain ⟨hk,hx⟩ := Bits.refine_some h.1 (Range.toBits_sound h.2)
  simp only [reduce, hk, Option.getD_some]
  exact ⟨hx, Range.narrow_sound h.2 (Range.fromBits_sound hx)⟩

theorem reduce_bits_le (h : p.reduce.bits.contains x) : p.bits.contains x := by
  simp only [reduce, Bits.refine] at h
  split at h
  · exact (Bits.meet_iff.mp h).1
  · exact h

theorem reduce_range_le (h : p.reduce.range.contains x) : p.range.contains x :=
  Range.narrow_le h

theorem reduce_exact : p.reduce.contains x ↔ p.contains x :=
  ⟨fun h => ⟨reduce_bits_le h.1, reduce_range_le h.2⟩, reduce_sound⟩

end Product
end Fission.Solver.Word
