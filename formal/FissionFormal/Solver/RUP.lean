import FissionFormal.Solver.CNF

/-! A small independent RUP model with explicit clause hints. Each hint must
be active. Hints replace the production scanner and its assignment buffers.
Rejection includes missing evidence and carries no satisfiability claim. -/
namespace Fission.Solver.AIG.RUP

/-- bad lists literals assumed false. A unit forces its complement false. -/
def conflict (f : Formula) (bad : Clause) : List Clause → Bool
  | [] => false
  | c :: rest =>
    if c ∈ f then
      match c.filter (fun a => decide (a ∉ bad)) with
      | [] => true
      | [a] => conflict f (a.flip :: bad) rest
      | _ => false
    else false

theorem conflict_sound {f : Formula} {σ : Values} (model : Holds σ f)
    {bad : Clause} (consistent : ∀ a ∈ bad, a.read σ = false) (hints : List Clause) :
    conflict f bad hints = false := by
  induction hints generalizing bad with
  | nil => rfl
  | cons c rest ih =>
    rw [conflict]
    split
    · rename_i active
      obtain ⟨a, mem, sat⟩ := model c active
      have kept : a ∈ c.filter (fun l => decide (l ∉ bad)) := by
        apply List.mem_filter.mpr
        refine ⟨mem, decide_eq_true ?_⟩
        intro h
        simpa [sat] using consistent a h
      split
      · rename_i h
        rw [h] at kept; simp at kept
      · rename_i b h
        rw [h] at kept; simp at kept
        subst b
        apply ih
        simpa [sat] using consistent
      · rfl
    · rfl

inductive Step where
  | add (c : Clause) (hints : List Clause)
  | delete (c : Clause)

/-- Require an active empty clause at the end, even after deletions. -/
def check (f : Formula) : List Step → Bool
  | [] => decide ([] ∈ f)
  | .add c hints :: rest => conflict f c hints && check (c :: f) rest
  | .delete c :: rest => check (f.erase c) rest

theorem check_sound {f : Formula} {steps : List Step} (accepted : check f steps = true) :
    ¬ ∃ σ, Holds σ f := by
  rintro ⟨σ, model⟩
  induction steps generalizing f with
  | nil =>
    have empty : [] ∈ f := of_decide_eq_true accepted
    simpa using model [] empty
  | cons step rest ih =>
    cases step with
    | delete c =>
      exact ih accepted (fun d hd => model d (List.mem_of_mem_erase hd))
    | add c hints =>
      simp only [check, Bool.and_eq_true] at accepted
      obtain ⟨proof, tail⟩ := accepted
      apply ih tail
      intro d hd
      rcases List.mem_cons.mp hd with rfl | prior
      · apply Classical.byContradiction
        intro missing
        have bad : ∀ a ∈ d, a.read σ = false := by
          intro a ha
          cases h : a.read σ with
          | false => rfl
          | true => exact False.elim (missing ⟨a, ha, h⟩)
        simp [conflict_sound model bad hints] at proof
      · exact model d prior

theorem no_inputs {g : Graph} {rs : List Lit} {m : Names} {steps : List Step}
    (vg : Valid g) (ok : Bounded g rs) (accepted : check (encode m g rs) steps = true) :
    ¬ ∃ x, Outputs (run x g) rs :=
  fun h => check_sound accepted ((sat_iff m vg ok).mp h)

/-- A checked contradiction for this exact compilation rules out the source
query, including on environments that differ only on unused input bits. -/
theorem no_query {g : Graph} {bs : List Bit} {m : Names} {steps : List Step}
    (vg : Valid g) (ok : ∀ a ∈ bs, a.bound ≤ g.length)
    (accepted : check (encode m (blastAll g bs).1 (blastAll g bs).2) steps = true) :
    ¬ ∃ x, ∀ a ∈ bs, a.eval (run x g) = true := by
  rintro ⟨x, inputs⟩
  obtain ⟨σ, model, _⟩ := (query_iff m vg bs ok x).mp inputs
  exact check_sound accepted ⟨σ, model⟩

end Fission.Solver.AIG.RUP
