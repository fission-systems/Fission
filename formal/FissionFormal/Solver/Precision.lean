import FissionFormal.Solver.KnownBits

/-! Transfer precision. Inputs on the more precise side are inhabited.
Conflicting refinements are handled separately by refine_none. -/

namespace Fission.Solver.Word.Bits
variable {w u v : Nat} {a b a' b' : Bits w} {x y : BitVec w}

theorem refl (a : Bits w) : a.Refines a := fun _ _ => ⟨id,id⟩

theorem refines_top (a : Bits w) : a.Refines (top w) := by simp [Refines, top]

theorem exact_refines (hx : a.contains x) : (exactBits x).Refines a := by
  intro i hi
  simpa [exactBits] using hx i hi

theorem full_eq (hx : a.contains x) (hf : a.full) : a = exactBits x := by
  have he := constant hx hf
  have hz : a.zeros = ~~~x := by
    apply BitVec.eq_of_getElem_eq
    intro i hi
    have h := congrArg (fun z : BitVec w => z[i]) hf
    specialize hx i hi
    simp at h ⊢
    grind
  cases a
  simp_all [exactBits]

theorem Refines.full_eq (ha : a.Refines a') (hx : a.contains x) (hf : a'.full) : a = a' := by
  have h : a.full := by
    apply BitVec.eq_of_getElem_eq
    intro i hi
    have := congrArg (fun z : BitVec w => z[i]) hf
    specialize ha i hi
    simp at this ⊢
    grind
  exact (Bits.full_eq hx h).trans (Bits.full_eq (ha.weaken hx) hf).symm

theorem Refines.empty (ha : a.Refines a') (h : a.emptyMask) : a'.emptyMask := by
  simp only [emptyMask, beq_iff_eq] at *
  apply BitVec.eq_of_getElem_eq
  intro i hi
  have := congrArg (fun z : BitVec w => z[i]) h
  specialize ha i hi
  simp at this ⊢
  grind

theorem addSub_mono (ha : a.Refines a') (hb : b.Refines b')
    (hx : a.contains x) (hy : b.contains y) (s : Bool) :
    (addSub s a b).Refines (addSub s a' b') := by
  by_cases h : a'.emptyMask || b'.emptyMask
  · simp only [addSub, ite_eq_left h]
    exact refines_top _
  have hn : ¬(a.emptyMask || b.emptyMask) := by
    simp only [Bool.or_eq_true] at h ⊢
    exact fun e => h (e.imp ha.empty hb.empty)
  simp only [addSub, ite_eq_right hn, ite_eq_right h]
  by_cases hf : w ≤ 64 ∧ a'.full ∧ b'.full
  · rw [ha.full_eq hx hf.2.1, hb.full_eq hy hf.2.2]
    exact refl _
  rw [ite_eq_right hf]
  split
  · rename_i hc
    rw [← constant hx hc.2.1, ← constant hy hc.2.2]
    exact exact_refines (ripple_sound (ha.weaken hx) (hb.weaken hy) _)
  · exact ripple_mono ha hb _

theorem mul_mono (ha : a.Refines a') (hb : b.Refines b')
    (hx : a.contains x) (hy : b.contains y) : (a.mul b).Refines (a'.mul b') := by
  by_cases hf : w ≤ 64 ∧ a'.full ∧ b'.full
  · rw [ha.full_eq hx hf.2.1, hb.full_eq hy hf.2.2]
    exact refl _
  simp only [mul, ite_eq_right hf]
  split
  · rename_i hc
    rw [← constant hx hc.2.1, ← constant hy hc.2.2]
    exact exact_refines (product_sound (ha.weaken hx) (hb.weaken hy))
  · exact product_mono ha hb

theorem extend_mono (ha : a.Refines a') (n : Nat) :
    (extend n a).Refines (extend n a') := by
  intro i hi
  simp only [extend, BitVec.getElem_not, BitVec.getElem_setWidth]
  by_cases hw : i < w
  · simp [BitVec.getLsbD_eq_getElem hw]
    exact ha i hw
  · simp [BitVec.getLsbD_of_ge _ _ (Nat.le_of_not_gt hw)]

theorem slice_mono (ha : a.Refines a') (i n : Nat) :
    (a.slice i n).Refines (a'.slice i n) := by
  intro j hj
  simp only [slice, BitVec.getElem_extractLsb']
  by_cases hw : i+j < w
  · simp only [BitVec.getLsbD_eq_getElem hw]
    exact ha _ hw
  · simp [BitVec.getLsbD_of_ge _ _ (Nat.le_of_not_gt hw)]

theorem append_mono {a a' : Bits u} {b b' : Bits v} (ha : a.Refines a') (hb : b.Refines b') :
    (a.append b).Refines (a'.append b') := by
  intro i hi
  simp only [append, BitVec.getElem_append]
  split
  · exact hb _ _
  · exact ha _ _

theorem choose_mono {c c' : Bits 1} {z : BitVec 1}
    (hc : c.Refines c') (hz : c.contains z) (ha : a.Refines a') (hb : b.Refines b') :
    (choose c a b).Refines (choose c' a' b') := by
  by_cases h : c'.full
  · rw [hc.full_eq hz h]
    simp only [choose, ite_eq_left h]
    split <;> assumption
  simp only [choose, ite_eq_right h]
  split
  · split <;> intro i hi <;> specialize ha i hi <;> specialize hb i hi <;> simp [join] <;> grind
  · exact (logic_mono ha hb).1


theorem constant_shift_mono (ha : a.Refines a') (n : Nat) :
    (a.left n).Refines (a'.left n) ∧ (a.right n).Refines (a'.right n) ∧
    (a.arithmetic n).Refines (a'.arithmetic n) := by
  refine ⟨?_, ?_, ?_⟩ <;> intro i hi
  · specialize ha (i - n) (by omega)
    simp only [left, BitVec.getElem_not, BitVec.getElem_shiftLeft]
    grind
  · simp only [right, BitVec.getElem_not, BitVec.getElem_ushiftRight]
    by_cases hw : n+i < w
    · simp [BitVec.getLsbD_eq_getElem hw]
      exact ha _ hw
    · simp [BitVec.getLsbD_of_ge _ _ (Nat.le_of_not_gt hw)]
  · simp only [arithmetic, BitVec.getElem_sshiftRight, BitVec.msb_eq_getLsbD_last]
    split
    · exact ha _ _
    · have hw : w-1 < w := by omega
      simp only [BitVec.getLsbD_eq_getElem hw]
      exact ha _ hw

theorem shift_mono (ha : a.Refines a') (hb : b.Refines b')
    (hx : a.contains x) (hy : b.contains y) :
    (shift left a b).Refines (shift left a' b') ∧
    (shift right a b).Refines (shift right a' b') ∧
    (shift arithmetic a b).Refines (shift arithmetic a' b') := by
  by_cases hf : b'.full
  · rw [hb.full_eq hy hf]
    simp only [shift, ite_eq_left hf]
    exact constant_shift_mono ha _
  simp only [shift, ite_eq_right hf]
  by_cases hz : a'.zeros = BitVec.allOnes w
  · have hfull : a'.full := by simp [full, hz]
    have he : x = 0 := by
      apply BitVec.eq_of_getElem_eq
      intro i hi
      simpa using ((ha.weaken hx) i hi).1 (by simp [hz])
    subst x
    rw [ha.full_eq hx hfull, full_eq (ha.weaken hx) hfull]
    split <;> simp [left, right, arithmetic, exactBits, Refines]
    intro i hi
    rw [BitVec.getElem_sshiftRight, BitVec.msb_eq_getLsbD_last]
    split <;> simp [BitVec.getLsbD_eq_getElem (by omega : w-1 < w)]
  · simp only [ite_eq_right hz]
    exact ⟨refines_top _, refines_top _, refines_top _⟩

end Fission.Solver.Word.Bits
