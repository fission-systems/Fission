import FissionFormal.Solver.Arithmetic

/-! Constant concatenation and bounded, offset-preserving slice search. -/

namespace Fission.Solver.Word
open Foundation
variable {w u v : Nat}

def concat (x : Expr u) (y : Expr v) : Expr (u + v) :=
  match x.literal, y.literal with
  | some a, some b => .lit ((a.setWidth (u + v) <<< v) ||| b.setWidth (u + v))
  | _, _ => .concat x y

@[simp] theorem concat_eval (ρ : Env) (x : Expr u) (y : Expr v) :
    (concat x y).eval ρ = x.eval ρ ++ y.eval ρ := by
  unfold concat
  split
  · simp only [lit_iff] at *
    subst_vars
    simp only [Expr.eval, ← BitVec.setWidth_append_eq_shiftLeft_setWidth_or, BitVec.setWidth_eq]
  · rfl

/-- Host recipe for a valid concatenation. Shift by the low operand's
width, mask in the container and project back to the result width. -/
theorem concat_host (a : BitVec u) (b : BitVec v) (h : u + v ≤ 64) :
    (masked (u + v) ((a.setWidth 64 <<< v) ||| b.setWidth 64)).setWidth (u + v) = a ++ b := by
  rw [masked_low h, ← BitVec.setWidth_append_eq_shiftLeft_setWidth_or,
      BitVec.setWidth_setWidth_of_le _ h, BitVec.setWidth_eq]

theorem slice_host (x : Raw) (i n : Nat) (h : n ≤ 64) :
    (masked n (x >>> i)).setWidth n = x.extractLsb' i n := by
  rw [masked_low h, BitVec.setWidth_ushiftRight_eq_extractLsb]

theorem nested_slice (x : BitVec w) (i j m n : Nat) (h : i + n ≤ m) :
    (x.extractLsb' j m).extractLsb' i n = x.extractLsb' (j + i) n := by
  apply BitVec.eq_of_getLsbD_eq
  intro k hk
  have h' : i + k < m := by omega
  simp [hk, h', Nat.add_assoc]

def rewidth (x : Expr u) (h : u = v) : Expr v := h ▸ x

@[simp] theorem rewidth_eval (ρ : Env) (x : Expr u) (h : u = v) :
    (rewidth x h).eval ρ = (x.eval ρ).setWidth v := by
  subst v
  simp [rewidth]

/-- A miss and an exhausted search both materialize the current slice.
Only a successful hop changes the source or the offset. -/
def extract (fuel : Nat) {w : Nat} (x : Expr w) (i n : Nat) : Expr n :=
  match fuel with
  | 0 => .slice x i n
  | k + 1 =>
    if h : i = 0 ∧ w = n then rewidth x h.2
    else match x with
    | .lit a => .lit ((a >>> i).setWidth n)
    | .slice a j m =>
      if i + n ≤ m then extract k a (j + i) n else .slice (.slice a j m) i n
    | .concat (u := p) (v := q) a b =>
      if q ≤ i ∧ i - q + n ≤ p then extract k a (i - q) n
      else if i + n ≤ q then extract k b i n else .slice (.concat a b) i n
    | e => .slice e i n

@[simp] theorem extract_eval (ρ : Env) (fuel : Nat) (x : Expr w) (i n : Nat) :
    (extract fuel x i n).eval ρ = (x.eval ρ).extractLsb' i n := by
  induction fuel generalizing w x i with
  | zero => rfl
  | succ fuel ih =>
    rw [extract]
    split
    next h =>
      obtain ⟨rfl, rfl⟩ := h
      simp [BitVec.extractLsb'_eq_self]
    cases x <;> try rfl
    · exact BitVec.setWidth_ushiftRight_eq_extractLsb
    · simp only [Expr.eval]
      split
      next h => rw [ih, BitVec.extractLsb'_append_eq_of_le h.1]
      split
      next h => rw [ih, BitVec.extractLsb'_append_eq_of_add_le h]
      rfl
    · simp only [Expr.eval]
      split
      next h => rw [ih, nested_slice _ _ _ _ _ h]
      rfl

end Fission.Solver.Word
