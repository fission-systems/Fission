import FissionFormal.Solver.Soundness

/-! Closure of the checked word fragment under structural rewriting. -/

namespace Fission.Solver.Word
open Foundation
variable {w u v : Nat} {x y z : Expr w}

theorem width_valid (hx : x.valid) : wordWidth w := by
  rw [Expr.valid.eq_def] at hx
  exact (Bool.and_eq_true_iff.mp hx).1

theorem binary_children {op : Bin} (h : x.binary = some (op, y, z))
    (hx : x.valid) : y.valid ∧ z.valid := by
  rw [binary_spec h] at hx
  simpa [Expr.valid, width_valid hx] using hx

theorem merge_valid (hx : x.valid) (op : Op) (k : BitVec w) : (merge op x k).valid := by
  unfold merge
  split <;> simp [Expr.valid, hx, width_valid hx]

theorem addSide_valid (left : Bool) (hx : x.valid) (hz : z.valid) :
    (addSide left x y z).valid := by
  unfold addSide
  split
  next a b h =>
    obtain ⟨ha,hb⟩ := binary_children h hx
    cases left <;> dsimp <;> split <;> first | exact hz | apply merge_valid; assumption
  next a b h =>
    split
    · exact (binary_children h hx).1
    · exact hz
  · exact hz

theorem nestedAdd_valid (hx : x.valid) (hy : y.valid) : (nestedAdd x y).valid := by
  apply addSide_valid _ hx
  apply addSide_valid _ hy
  simp [Expr.valid, hx, hy, width_valid hx]

theorem nestedSub_valid (hx : x.valid) (hy : y.valid) : (nestedSub x y).valid := by
  have miss : (Expr.bin .sub x y).valid := by simp [Expr.valid, hx, hy, width_valid hx]
  unfold nestedSub
  dsimp only
  split
  next a b h =>
    obtain ⟨ha,hb⟩ := binary_children h hx
    split
    · exact ha
    split
    · exact hb
    split
    · exact merge_valid ha _ _
    · exact miss
  next a b h =>
    split
    · exact merge_valid (binary_children h hx).1 _ _
    · exact miss
  · exact miss

theorem xorConst_valid (hx : x.valid) (k : BitVec w) : (xorConst x k).valid := by
  have hw := width_valid hx
  unfold xorConst
  split
  · simp [Expr.valid, hw]
  split
  · exact hx
  split
  next a b h =>
    obtain ⟨ha,hb⟩ := binary_children h hx
    split
    · exact merge_valid ha _ _
    · exact merge_valid hb _ _
    · simp [Expr.valid, hw, hx]
  · simp [Expr.valid, hw, hx]

theorem xorSide_valid (hx : x.valid) (hz : z.valid) : (xorSide x y z).valid := by
  unfold xorSide
  split
  next a b h =>
    obtain ⟨ha,hb⟩ := binary_children h hx
    split
    · exact ha
    split
    · exact hb
    split
    · split
      · exact xorConst_valid hx _
      · exact hz
    · exact hz
  · exact hz

theorem nestedXor_valid (hx : x.valid) (hy : y.valid) : (nestedXor x y).valid := by
  apply xorSide_valid hx
  apply xorSide_valid hy
  simp [Expr.valid, hx, hy, width_valid hx]

theorem identities_valid (op : Bin) (hx : x.valid) (hy : y.valid) :
    (identities op x y).valid := by
  cases op <;> simp only [identities]
  all_goals repeat' split
  all_goals simp [Expr.valid, hx, hy, width_valid hx,
    nestedAdd_valid hx hy, nestedSub_valid hx hy, nestedXor_valid hx hy]

theorem binary_valid (op : Bin) (hx : x.valid) (hy : y.valid) :
    (binary op x y).valid := by
  unfold binary
  split
  · cases op <;> simp [fold, Expr.valid, width_valid hx]
  · exact identities_valid _ hx hy

theorem extract_valid (fuel : Nat) {i n : Nat} (hx : x.valid) (hn : wordWidth n)
    (hi : i + n ≤ w) : (extract fuel x i n).valid := by
  induction fuel generalizing w x i with
  | zero => simp [extract, Expr.valid, hn, hx, hi]
  | succ fuel ih =>
    rw [extract]
    split
    next h =>
      obtain ⟨_, rfl⟩ := h
      exact hx
    cases x <;> simp only
    case lit => simp [Expr.valid, hn]
    case concat u v a b =>
      simp [Expr.valid] at hx
      split
      next h => exact ih hx.2.1 h.2
      split
      next h => exact ih hx.2.2 h
      simp [Expr.valid, hn, hx, hi]
    case slice w a j m =>
      simp [Expr.valid] at hx
      split
      · exact ih hx.2.1 (by omega)
      contradiction
    all_goals simp [Expr.valid, hn, hi] at hx ⊢ <;> exact hx

theorem equalArms_valid {c : Expr 1} (hc : c.valid) (hx : x.valid) (hy : y.valid) :
    (equalArms c x y).valid := by
  unfold equalArms
  split
  · exact hx
  split
  · split
    · exact rewidth_valid hc _
    split
    · exact rewidth_valid (xorConst_valid hc _) _
    · apply rewidth_valid
      simp [Expr.valid, hc, hx, hy, width_valid hx]
  · apply rewidth_valid
    simp [Expr.valid, hc, hx, hy, width_valid hx]

theorem mux_valid {c : Expr 1} {a : Expr u} {b : Expr v}
    (hc : c.valid) (ha : a.valid) (hb : b.valid) (hw : wordWidth (max u v)) :
    (mux c a b).valid := by
  have miss : (Expr.mux c a b).valid := by simp [Expr.valid, hc, ha, hb, hw]
  unfold mux
  split
  · split <;> split <;> first | exact miss | apply rewidth_valid; assumption
  · split
    · exact rewidth_valid (equalArms_valid hc ha (rewidth_valid hb _)) _
    · exact miss

theorem analyze_valid (A : Analysis) (hx : x.valid) : (analyze A x).valid := by
  unfold analyze
  repeat' split
  all_goals simp [Expr.valid, hx, width_valid hx]

theorem dispatch_valid (A : Analysis) (hx : x.valid) (hy : y.valid) :
    (dispatch A x y).valid := by
  unfold dispatch
  split
  · exact analyze_valid A hx
  · exact hy

theorem compare_valid (op : Cmp) (hx : x.valid) (hy : y.valid) :
    (compare op x y).valid := by
  have hw : wordWidth 1 := by decide
  unfold compare
  split
  · simp [Expr.valid, hw]
  split
  · cases op <;> simp [Expr.valid, hw]
  · simp [Expr.valid, hx, hy, hw]

theorem concat_valid {a : Expr u} {b : Expr v} (ha : a.valid) (hb : b.valid)
    (hw : wordWidth (u + v)) : (concat a b).valid := by
  unfold concat
  split <;> simp [Expr.valid, hw, ha, hb]

theorem pass_valid (A : Analysis) (hx : x.valid) : (pass A x).valid := by
  induction x <;> simp only [pass] <;> try exact hx
  all_goals simp [Expr.valid] at hx
  case mixed ihx ihy =>
    apply analyze_valid
    simp [Expr.valid, hx, ihx hx.2.1.2, ihy hx.2.2]
  case mux ihc ihx ihy =>
    unfold visitMux
    split
    next h => exact (early_sound h).2.1 (ihx hx.2.1.2) (ihy hx.2.2)
    apply dispatch_valid
    · simp [Expr.valid, hx, ihc hx.2.1.1, ihx hx.2.1.2, ihy hx.2.2]
    · exact mux_valid (ihc hx.2.1.1) (ihx hx.2.1.2) (ihy hx.2.2) hx.1
  case slice ih =>
    apply dispatch_valid
    · simp [Expr.valid, hx, ih hx.2.1]
    · exact extract_valid _ (ih hx.2.1) hx.1 hx.2.2
  all_goals
    rename_i ihx ihy
    have ha := ihx hx.2.1
    have hb := ihy hx.2.2
    apply dispatch_valid
    · simp [Expr.valid, hx, ha, hb]
    first
    | exact binary_valid _ ha hb
    | exact compare_valid _ ha hb
    | exact concat_valid ha hb hx.1

theorem checked_success (A : Analysis) (hx : x.valid) :
    checked A x true = .ok (pass A x) := by
  simp [checked, hx, pass_valid A hx]

end Fission.Solver.Word
