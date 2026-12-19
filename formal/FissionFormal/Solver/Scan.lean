import FissionFormal.Solver.Select

/-! Width stack for the dead branch of an Ite. Compilation counts Visit
steps separately from reductions. Comparisons and slices need one visit,
signed division and shifts inspect only the first child. -/

namespace Fission.Solver.Word
open Foundation
variable {w u v : Nat}

inductive WidthStep where
  | push (n : Nat)
  | sum
  | larger

def executeWidth : List WidthStep → List Nat → Option (List Nat)
  | [], s => some s
  | .push n :: more, s => executeWidth more (n :: s)
  | .sum :: more, b :: a :: s => executeWidth more ((a + b) :: s)
  | .larger :: more, b :: a :: s => executeWidth more (max a b :: s)
  | _, _ => none

structure Plan where
  visits : Nat
  code : List WidthStep

def Plan.pair (p q : Plan) (op : WidthStep) : Plan :=
  ⟨1 + p.visits + q.visits, p.code ++ q.code ++ [op]⟩

def widthPlan {w : Nat} (e : Expr w) : Plan :=
  match e with
  | .var _ | .lit _ | .slice .. | .cmp .. => ⟨1, [.push w]⟩
  | .bin op a b =>
    match op with
    | .shl | .lshr | .ashr | .sdiv | .srem | .smod =>
      ⟨1 + (widthPlan a).visits, (widthPlan a).code⟩
    | _ => (widthPlan a).pair (widthPlan b) .larger
  | .mixed op a b =>
    match op with
    | .eq | .neq | .ult | .ule => ⟨1, [.push 1]⟩
    | _ => (widthPlan a).pair (widthPlan b) .larger
  | .concat a b => (widthPlan a).pair (widthPlan b) .sum
  | .mux _ a b => (widthPlan a).pair (widthPlan b) .larger

/-- For any continuation and stack, a subtree adds exactly its width.
The mathematical stack uses Nat. On validated inputs every sum is ≤ 64. -/
theorem width_stack (x : Expr w) (more : List WidthStep) (s : List Nat) :
    executeWidth ((widthPlan x).code ++ more) s = executeWidth more (w :: s) := by
  induction x generalizing more s <;> try rfl
  case bin op a b ha hb =>
    cases op <;> simp [widthPlan, Plan.pair, ha, hb, executeWidth]
  case mixed op a b ha hb =>
    cases op <;> simp [widthPlan, Plan.pair, ha, hb, executeWidth, Mixed.width]
  all_goals simp [widthPlan, Plan.pair, *, executeWidth]

def scan (x : Expr w) (limit : Nat := 4096) : Option Nat :=
  let p := widthPlan x
  if p.visits ≤ limit then (executeWidth p.code []).bind List.head? else none

theorem scan_eq (x : Expr w) (limit : Nat) :
    scan x limit = if (widthPlan x).visits ≤ limit then some w else none := by
  have h := width_stack x [] []
  simp only [List.append_nil, executeWidth] at h
  simp [scan, h]

/-- Inspect only the unprocessed dead source's width. The thunks
represent the recursive calls that would otherwise process both arms. -/
def early (c : Expr 1) (a : Expr u) (b : Expr v)
    (x : Unit → Expr u) (y : Unit → Expr v) : Option (Expr (max u v)) :=
  match c.literal with
  | none => none
  | some k =>
    if k = 1#1 then
      if h : wordWidth u ∧ scan b = some v ∧ v ≤ u then
        some (rewidth (x ()) (Nat.max_eq_left h.2.2).symm)
      else none
    else
      if h : wordWidth v ∧ scan a = some u ∧ u ≤ v then
        some (rewidth (y ()) (Nat.max_eq_right h.2.2).symm)
      else none

theorem rewidth_valid {a : Expr u} (ha : a.valid) (h : u = v) :
    (rewidth a h).valid := by
  subst v
  exact ha

theorem early_sound {c : Expr 1} {a : Expr u} {b : Expr v}
    {x : Unit → Expr u} {y : Unit → Expr v} {out : Expr (max u v)}
    (h : early c a b x y = some out) :
    ((widthPlan b).visits ≤ 4096 ∧ v ≤ u ∨ (widthPlan a).visits ≤ 4096 ∧ u ≤ v) ∧
    ((x ()).valid → (y ()).valid → out.valid) ∧
    ∀ ρ, out.eval ρ = (Expr.mux c (x ()) (y ())).eval ρ := by
  unfold early at h
  split at h <;> try contradiction
  next k hk =>
    rw [lit_iff] at hk
    subst c
    split at h <;> split at h <;> try contradiction
    · rename_i hc hb
      cases h
      have hs := hb.2.1
      simp [scan_eq] at hs
      refine ⟨Or.inl ⟨hs, hb.2.2⟩, ?_, ?_⟩
      · intro hx _
        exact rewidth_valid hx _
      · intro ρ
        simp [Expr.eval, hc]
    · rename_i hc ha
      cases h
      have hs := ha.2.1
      simp [scan_eq] at hs
      refine ⟨Or.inr ⟨hs, ha.2.2⟩, ?_, ?_⟩
      · intro _ hy
        exact rewidth_valid hy _
      · intro ρ
        simp [Expr.eval, hc]

end Fission.Solver.Word
