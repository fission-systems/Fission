import FissionFormal.Solver.Equations

/-! Scope semantics for a list of asserted equalities. Keep every defining
assertion. A substitution is usable only in its retained context. -/
namespace Fission.Solver.Word.Equation

structure Binding where
  width : Nat
  id : Nat
  rhs : Expr width

def Binding.valid (ρ : Env) (b : Binding) :=
  (Expr.var (w := b.width) b.id).eval ρ = b.rhs.eval ρ

def replace (b : Binding) {w : Nat} (e : Expr w) : Expr w :=
  match e with
  | .var id => if h : b.width = w then (if id = b.id then h ▸ b.rhs else .var id) else .var id
  | .lit x => .lit x
  | .bin op x y => .bin op (replace b x) (replace b y)
  | .mixed op x y => .mixed op (replace b x) (replace b y)
  | .cmp op x y => .cmp op (replace b x) (replace b y)
  | .slice x i n => .slice (replace b x) i n
  | .concat x y => .concat (replace b x) (replace b y)
  | .mux c x y => .mux (replace b c) (replace b x) (replace b y)

theorem replace_eval {ρ : Env} {b : Binding} (hb : b.valid ρ) {w : Nat} (e : Expr w) :
    (replace b e).eval ρ = e.eval ρ := by
  induction e <;> simp only [replace, Expr.eval, *]
  case var w id =>
    split
    · subst w
      split
      · subst id
        exact hb.symm
      · rfl
    · rfl

abbrev Scope := List Binding
def valid (ρ : Env) (s : Scope) := ∀ b ∈ s, b.valid ρ

/-- Any bounded sequence of replacements preserves evaluation, including
partial expansion. A declined traversal uses the empty sequence. -/
def resolve (s : Scope) {w : Nat} (e : Expr w) := s.foldl (fun t b => replace b t) e

theorem resolve_eval {ρ : Env} {s : Scope} (hs : valid ρ s) {w : Nat} (e : Expr w) :
    (resolve s e).eval ρ = e.eval ρ := by
  induction s generalizing e with
  | nil => rfl
  | cons b s ih =>
    exact (ih (fun t ht => hs t (List.mem_cons_of_mem _ ht)) (replace b e)).trans
      (replace_eval (hs b (by simp)) e)

structure Request where
  width : Nat
  left : Expr width
  right : Expr width
  index : Nat
  cache : Bool

def Request.satisfied (ρ : Env) (r : Request) := r.left.eval ρ = r.right.eval ρ

def answer (s : Scope) (r : Request) :=
  rewrite (resolve s r.left) (resolve s r.right) r.index

theorem answer_iff {ρ : Env} {s : Scope} (hs : valid ρ s) (r : Request) :
    holds ρ (answer s r) ↔ r.satisfied ρ := by
  rw [answer, rewrite_iff, resolve_eval hs, resolve_eval hs]
  rfl

/-- The cache flag abstracts the fresh-ID, occurs and resource checks.
Even accepting a cyclic equality cannot change the meaning of a finite
substitution under that equality. No termination claim for Rust follows. -/
def learn (s : Scope) (r : Request) : Expr 1 → Scope
  | .cmp (w := n) .eq (.var id) y =>
    if r.cache ∧ n = r.width then ⟨n,id,y⟩ :: s else s
  | _ => s

theorem learn_sound {ρ : Env} {s : Scope} (hs : valid ρ s) (r : Request)
    {p : Expr 1} (hp : holds ρ p) : valid ρ (learn s r p) := by
  unfold learn
  split
  · rename_i n id y
    split
    · intro b hb
      rcases List.mem_cons.mp hb with rfl|hb
      · exact (eq_iff ρ _ _).mp hp
      · exact hs b hb
    · exact hs
  · exact hs

def run (s : Scope) : List Request → List (Expr 1) × Scope
  | [] => ([], s)
  | r::rs =>
    let p := answer s r
    let tail := run (learn s r p) rs
    (p::tail.1, tail.2)

def models (ρ : Env) (rs : List Request) := ∀ r ∈ rs, r.satisfied ρ
def accepts (ρ : Env) (ps : List (Expr 1)) := ∀ p ∈ ps, holds ρ p

theorem run_sound {ρ : Env} {s : Scope} (hs : valid ρ s) (rs : List Request) :
    (accepts ρ (run s rs).1 ↔ models ρ rs) ∧
    (accepts ρ (run s rs).1 → valid ρ (run s rs).2) := by
  induction rs generalizing s with
  | nil => simpa [run, accepts, models] using hs
  | cons r rs ih =>
    have step := answer_iff hs r
    simp only [run, accepts, models, List.forall_mem_cons]
    constructor
    · constructor
      · rintro ⟨hp,ht⟩
        exact ⟨step.mp hp,(ih (learn_sound hs r hp)).1.mp ht⟩
      · rintro ⟨hr,ht⟩
        exact ⟨step.mpr hr,(ih (learn_sound hs r (step.mpr hr))).1.mpr ht⟩
    · rintro ⟨hp,ht⟩
      exact (ih (learn_sound hs r hp)).2 ht

/-- Only the persistent scope escapes. Temporary definitions stay local. -/
def query (base extra : List Request) : List (Expr 1) × Scope :=
  let p := run [] base
  (p.1 ++ (run p.2 extra).1, p.2)

theorem rollback (base extra : List Request) :
    (query base extra).2 = (run [] base).2 := rfl

theorem query_iff (ρ : Env) (base extra : List Request) :
    accepts ρ (query base extra).1 ↔ models ρ base ∧ models ρ extra := by
  have h := run_sound (ρ := ρ) (s := []) (by simp [valid]) base
  simp only [query, accepts, List.forall_mem_append]
  constructor
  · rintro ⟨hp,ht⟩
    exact ⟨h.1.mp hp,(run_sound (h.2 hp) extra).1.mp ht⟩
  · rintro ⟨hp,ht⟩
    exact ⟨h.1.mpr hp,(run_sound (h.2 (h.1.mpr hp)) extra).1.mpr ht⟩

/-- A subsequent query reuses only persistent definitions. Even an
inconsistent earlier query imposes no condition on the new environment. -/
theorem next_query_iff (ρ : Env) (base previous next : List Request) :
    accepts ρ ((run [] base).1 ++ (run (query base previous).2 next).1) ↔
      models ρ base ∧ models ρ next := by
  rw [rollback]
  exact query_iff ρ base next

end Fission.Solver.Word.Equation
