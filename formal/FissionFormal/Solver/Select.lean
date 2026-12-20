import FissionFormal.Solver.Slices

/-! Ite selects a branch only if its width already matches the result.
The direct and inverted Boolean identities require one-bit arms. -/

namespace Fission.Solver.Word
variable {w u v : Nat}

def equalArms (c : Expr 1) (x y : Expr w) : Expr w :=
  if x = y then x else
  if h : w = 1 then
    if x.literal = some 1 ∧ y.literal = some 0 then rewidth c h.symm
    else if x.literal = some 0 ∧ y.literal = some 1 then rewidth (xorConst c 1) h.symm
    else rewidth (.mux c x y) (Nat.max_self w)
  else rewidth (.mux c x y) (Nat.max_self w)

theorem equalArms_eval (ρ : Env) (c : Expr 1) (x y : Expr w) :
    (equalArms c x y).eval ρ = if c.eval ρ = 1 then x.eval ρ else y.eval ρ := by
  unfold equalArms
  split
  · subst y
    simp
  split
  next h =>
    subst w
    split
    next h =>
      obtain ⟨h₁, h₂⟩ := h
      rw [literal_spec h₁, literal_spec h₂]
      rcases BitVec.eq_zero_or_eq_one (c.eval ρ) with hc | hc <;> simp [Expr.eval, hc]
    split
    next h =>
      obtain ⟨h₁, h₂⟩ := h
      rw [literal_spec h₁, literal_spec h₂]
      rcases BitVec.eq_zero_or_eq_one (c.eval ρ) with hc | hc <;>
        simp [Expr.eval, xorConst_eval, hc]
    simp [Expr.eval]
    split <;> rw [BitVec.setWidth_setWidth_of_le _ (Nat.le_max_left _ _), BitVec.setWidth_eq]
  simp [Expr.eval]
  split <;> rw [BitVec.setWidth_setWidth_of_le _ (Nat.le_max_left _ _), BitVec.setWidth_eq]

def mux (c : Expr 1) (x : Expr u) (y : Expr v) : Expr (max u v) :=
  match c.literal with
  | some b =>
    if b = 1 then
      if h : v ≤ u then rewidth x (Nat.max_eq_left h).symm else .mux c x y
    else
      if h : u ≤ v then rewidth y (Nat.max_eq_right h).symm else .mux c x y
  | none =>
    if h : v = u then
      rewidth (equalArms c x (rewidth y h)) (Nat.max_eq_left (Nat.le_of_eq h)).symm
    else .mux c x y

@[simp] theorem mux_eval (ρ : Env) (c : Expr 1) (x : Expr u) (y : Expr v) :
    (mux c x y).eval ρ =
      if c.eval ρ = 1 then (x.eval ρ).setWidth (max u v) else (y.eval ρ).setWidth (max u v) := by
  unfold mux
  split
  · simp only [lit_iff] at *
    subst_vars
    split <;> split <;> simp_all [Expr.eval]
  · split
    · subst v
      simp [equalArms_eval]
      split <;> rfl
    · rfl

end Fission.Solver.Word
