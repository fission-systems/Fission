import FissionFormal.Solver.EquationDivide

/-! Isolate any odd pivot selected by the circuit cost heuristic.
An unavailable or invalid selection leaves the original assertion intact. -/
namespace Fission.Solver.Word.Equation
variable {w n k : Nat}

def holds (ρ : Env) (p : Expr 1) := p.eval ρ = 1

theorem eq_iff (ρ : Env) (x y : Expr w) :
    holds ρ (.cmp .eq x y) ↔ x.eval ρ = y.eval ρ := by
  by_cases h : x.eval ρ = y.eval ρ
  · simp [holds, Expr.eval, Cmp.eval, h]
  · have hb := beq_eq_false_iff_ne.mpr h
    simp [holds, Expr.eval, Cmp.eval, hb, h]

/-- Accumulate the scaled RHS, including the unit and minus-unit paths. -/
def emit (s : BitVec w) (acc : Expr w) : Terms w → Expr w
  | [] => acc
  | (e,a)::ts =>
    let c := s*a
    let next := if c = 0 then acc
      else if 1 < w ∧ c = -1 then .bin .sub acc e
      else if c = 1 then .bin .add acc e
      else .bin .add acc (.bin .mul (.lit c) e)
    emit s next ts

theorem emit_sound (ρ : Env) (s : BitVec w) (acc : Expr w) (ts : Terms w) :
    (emit s acc ts).eval ρ = acc.eval ρ + s * total ρ ts := by
  induction ts generalizing acc with
  | nil => simp [emit, total]
  | cons t ts ih =>
    rcases t with ⟨e,a⟩
    rw [emit, ih, total]
    repeat' split
    all_goals try simp only [Expr.eval, Bin.eval]
    all_goals grind

theorem remove_sound (ρ : Env) {ts : Terms w} {i : Nat} {t : Term w} (ht : ts[i]? = some t) :
    total ρ ts = t.2 * t.1.eval ρ + total ρ (ts.eraseIdx i) := by
  induction ts generalizing i with
  | nil => simp at ht
  | cons p ts ih =>
    rcases p with ⟨e,a⟩
    cases i with
    | zero => simp at ht; subst t; rfl
    | succ i =>
      rw [List.getElem?_cons_succ] at ht
      rw [List.eraseIdx_cons_succ, total, total, ih ht]
      grind

def isolate (f : Form w) (i : Nat) (t : Term w) : Expr 1 :=
  let scale := -(newton t.2 6)
  .cmp .eq t.1 (emit scale (.lit (scale*f.c)) (f.ts.eraseIdx i))

theorem isolate_iff (ρ : Env) (f : Form w) {i : Nat} {t : Term w}
    (hw : w ≤ 64) (ht : f.ts[i]? = some t) (ha : odd t.2) :
    holds ρ (isolate f i t) ↔ f.value ρ = 0 := by
  have hi := inverse_sound hw ha
  rw [isolate, eq_iff, emit_sound, Expr.eval, Form.value, remove_sound ρ ht]
  grind

def pivot (f : Form w) (i : Nat) (original : Expr 1) : Expr 1 :=
  match f.ts[i]? with
  | none => original
  | some t => if t.2.toNat % 2 = 1 then isolate f i t else original

theorem pivot_iff (ρ : Env) (f : Form w) (i : Nat) (original : Expr 1)
    (hw : w ≤ 64) (he : holds ρ original ↔ f.value ρ = 0) :
    holds ρ (pivot f i original) ↔ f.value ρ = 0 := by
  unfold pivot
  split
  · exact he
  split
  · exact isolate_iff ρ f hw ‹_› (by assumption)
  · exact he

theorem pivot_exists {ts : Terms w} (h : k+n = w) (hk : common ts w = k) (hn : 0 < n) :
    ∃ (i : Nat) (t : Term n), (divideTerms n k ts)[i]? = some t ∧ odd t.2 := by
  obtain ⟨t,ht,ho⟩ := has_odd h hk hn
  obtain ⟨i,hi⟩ := List.mem_iff_getElem?.mp ht
  exact ⟨i,t,hi,ho⟩

def solve (f : Form w) (i : Nat) (original : Expr 1) : Expr 1 :=
  if f.ts.isEmpty then .lit (BitVec.ofBool (f.c == 0)) else
  let k := common f.ts w
  if 2^k ∣ f.c.toNat then pivot (divide (w-k) k f) i original else .lit 0

theorem solve_iff (ρ : Env) (f : Form w) (i : Nat) (original : Expr 1)
    (hw : w ≤ 64) (he : holds ρ original ↔ f.value ρ = 0) :
    holds ρ (solve f i original) ↔ f.value ρ = 0 := by
  simp only [solve]
  split
  · rename_i h
    simp at h
    by_cases hc : f.c = 0#w
    · simp [holds, Expr.eval, Form.value, h, total, hc]
    · simp [holds, Expr.eval, Form.value, h, total, beq_eq_false_iff_ne.mpr hc, hc]
  have spec := common_spec f.ts w
  have h := divide_iff ρ f (Nat.add_sub_of_le spec.1) spec.2.1
  split
  · rename_i hc
    simp only [hc, true_and] at h
    exact (pivot_iff ρ _ i original (by omega) (he.trans h)).trans h.symm
  · rename_i hc
    rw [h]
    simp [hc, holds, Expr.eval]

def rewrite (x y : Expr w) (i : Nat) : Expr 1 :=
  if 0 < w ∧ w ≤ 64 then solve (normalize x y) i (.cmp .eq x y) else .cmp .eq x y

theorem rewrite_iff (ρ : Env) (x y : Expr w) (i : Nat) :
    holds ρ (rewrite x y i) ↔ x.eval ρ = y.eval ρ := by
  unfold rewrite
  split
  · rename_i hw
    have h := normalize_iff ρ x y
    exact (solve_iff ρ _ i _ hw.2 ((eq_iff ρ x y).trans h.symm)).trans h
  · exact eq_iff ρ x y

end Fission.Solver.Word.Equation
