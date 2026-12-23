import FissionFormal.Solver.AIG

/-! Tseitin encoding for a finite arena and a conjunction of assertions.
CNF variable numbers may be unrelated to AIG allocation order. -/
namespace Fission.Solver.AIG

abbrev Clause := List Lit
abbrev Formula := List Clause

def Holds (σ : Values) (f : Formula) : Prop :=
  ∀ c ∈ f, ∃ a ∈ c, a.read σ = true

@[simp] theorem holds_append (σ : Values) (f h : Formula) :
    Holds σ (f ++ h) ↔ Holds σ f ∧ Holds σ h := by
  simp [Holds, or_imp, forall_and]

/-- Complete the injective mapping on used IDs arbitrarily on unused IDs.
Only reachable finite IDs are serialized. Zero is reserved for constants. -/
structure Names where
  name : Nat → Nat
  back : Nat → Nat
  positive : ∀ i, 0 < i → 0 < name i
  left : ∀ i, 0 < i → back (name i) = i

variable (m : Names)

def project (σ : Values) : Values := fun i => σ (m.name i)
def liftModel (v : Values) : Values := fun i => v (m.back i)
def rename (a : Lit) : Lit := ⟨m.name a.idx, a.inv⟩

theorem rename_read (σ : Values) (a : Lit) (h : 0 < a.idx) :
    (rename m a).read σ = a.read (project m σ) := by
  simp [rename, Lit.read, project, Nat.ne_of_gt h, Nat.ne_of_gt (m.positive _ h)]

def clauses (i : Nat) : Node → Formula
  | .input => []
  | .gate a b =>
    let out : Lit := ⟨m.name i, false⟩
    [[out.flip, rename m a], [out.flip, rename m b], [(rename m a).flip, (rename m b).flip, out]]

def defs : Graph → Formula
  | [] => []
  | t :: g => defs g ++ clauses m (g.length + 1) t

def assertLit (a : Lit) : Formula :=
  if a.idx = 0 then (if a.inv then [] else [[]]) else [[rename m a]]

def encode (g : Graph) (roots : List Lit) : Formula :=
  defs m g ++ roots.flatMap (assertLit m)

theorem three_clauses (σ : Values) {i : Nat} (hi : 0 < i) {a b : Lit}
    (ha : 0 < a.idx) (hb : 0 < b.idx) :
    Holds σ (clauses m i (.gate a b)) ↔
    project m σ i = (a.read (project m σ) && b.read (project m σ)) := by
  have out : Lit.read σ ⟨m.name i, false⟩ = project m σ i := by
    simp [Lit.read, project, Nat.ne_of_gt (m.positive _ hi)]
  simp [Holds, clauses, out, rename_read m σ a ha, rename_read m σ b hb]
  cases project m σ i <;> cases a.read (project m σ) <;>
    cases b.read (project m σ) <;> simp

theorem assert_exact (σ : Values) (a : Lit) :
    Holds σ (assertLit m a) ↔ a.read (project m σ) = true := by
  unfold assertLit
  split
  · rename_i h
    cases hi : a.inv <;> simp [Holds, Lit.read, h, hi]
  · simp [Holds, rename_read m σ a (by omega)]

def Outputs (v : Values) (roots : List Lit) := ∀ a ∈ roots, a.read v = true

theorem roots_exact (σ : Values) (roots : List Lit) :
    Holds σ (roots.flatMap (assertLit m)) ↔ Outputs (project m σ) roots := by
  induction roots with
  | nil => simp [Outputs, Holds]
  | cons a rest ih => simp [assert_exact, ih, Outputs]

/-- Pins constrain only inputs. Auxiliary values in the input environment
are irrelevant, including those belonging to unreachable gates. -/
def Pins (x v : Values) : Graph → Prop
  | [] => True
  | .input :: g => Pins x v g ∧ v (g.length + 1) = x (g.length + 1)
  | .gate _ _ :: g => Pins x v g

theorem node_agree {g : Graph} {t : Node} (ok : t.ok g.length)
    (x : Values) {u v : Values} (h : Agree g.length u v) (i : Nat) :
    t.value x u i = t.value x v i := by
  cases t with
  | input => rfl
  | gate a b =>
    obtain ⟨_, ha, _, hb⟩ := ok
    simp only [Node.value, read_agree h a ha, read_agree h b hb]

theorem step_exact (x σ : Values) {t : Node} {g : Graph} (ok : t.ok g.length) :
    Holds σ (defs m (t :: g)) ∧ Pins x (project m σ) (t :: g) ↔
    (Holds σ (defs m g) ∧ Pins x (project m σ) g) ∧
    project m σ (g.length + 1) = t.value x (project m σ) (g.length + 1) := by
  cases t with
  | input => simp [defs, clauses, Pins, Node.value, and_assoc]
  | gate a b =>
    obtain ⟨ha, _, hb, _⟩ := ok
    simp only [defs, holds_append, three_clauses m σ (Nat.succ_pos _) ha hb, Pins, Node.value]
    exact ⟨fun h => ⟨⟨h.1.1, h.2⟩, h.1.2⟩, fun h => ⟨⟨h.1.1, h.2⟩, h.1.2⟩⟩

/-- Exact graph characterization under fixed inputs. Every auxiliary is
forced to its computed value. No total assignment outside the graph is fixed. -/
theorem graph_exact {g : Graph} (vg : Valid g) (x σ : Values) :
    Holds σ (defs m g) ∧ Pins x (project m σ) g ↔
      Agree g.length (project m σ) (run x g) := by
  induction g with
  | nil => simp [defs, Holds, Pins, Agree]; intros; omega
  | cons t g ih =>
    obtain ⟨valid, ok⟩ := vg
    rw [step_exact m x σ ok, ih valid]
    constructor
    · rintro ⟨old, last⟩ i pos bound
      simp only [List.length_cons] at bound
      by_cases hi : i = g.length + 1
      · subst i
        simpa [run] using last.trans (node_agree ok x old (g.length + 1))
      · simpa [run, hi] using old i pos (by omega)
    · intro all
      have old : Agree g.length (project m σ) (run x g) := fun i p q =>
        (all i p (Nat.le_succ_of_le q)).trans (older x t g i p q)
      refine ⟨old, ?_⟩
      rw [node_agree ok x old, all _ (Nat.succ_pos _) (Nat.le_refl (g.length + 1))]
      simp [run]

theorem extend_model {g : Graph} (vg : Valid g) (x : Values) :
    Holds (liftModel m (run x g)) (defs m g) ∧
      Pins x (project m (liftModel m (run x g))) g := by
  apply (graph_exact m vg x _).mpr
  intro i hi _
  simp [project, liftModel, m.left i hi]

theorem self_pins (v : Values) (g : Graph) : Pins v v g := by
  induction g with
  | nil => trivial
  | cons t g ih => cases t <;> simp [Pins, ih]

theorem recover {g : Graph} (vg : Valid g) {σ : Values} (model : Holds σ (defs m g)) :
    Agree g.length (project m σ) (run (project m σ) g) :=
  (graph_exact m vg _ _).mp ⟨model, self_pins _ g⟩

def Bounded (g : Graph) (rs : List Lit) := ∀ a ∈ rs, a.idx ≤ g.length

theorem outputs_congr {g : Graph} {u v : Values} {rs : List Lit}
    (ok : Bounded g rs) (same : Agree g.length u v) :
    Outputs u rs ↔ Outputs v rs :=
  ⟨fun h a ha => (read_agree same a (ok a ha)).symm.trans (h a ha),
   fun h a ha => (read_agree same a (ok a ha)).trans (h a ha)⟩

/-- Pointwise existential equivalence, stronger than global equisatisfiability. -/
theorem pinned_iff {g : Graph} {rs : List Lit} (vg : Valid g) (ok : Bounded g rs) (x : Values) :
    Outputs (run x g) rs ↔ ∃ σ, Holds σ (encode m g rs) ∧ Pins x (project m σ) g := by
  simp only [encode, holds_append, roots_exact]
  constructor
  · intro h
    obtain ⟨model, pins⟩ := extend_model m vg x
    have eq := (graph_exact m vg x _).mp ⟨model, pins⟩
    exact ⟨_, ⟨model, (outputs_congr ok eq).mpr h⟩, pins⟩
  · rintro ⟨σ, ⟨model, roots⟩, pins⟩
    exact (outputs_congr ok ((graph_exact m vg x σ).mp ⟨model, pins⟩)).mp roots

theorem sat_iff {g : Graph} {rs : List Lit} (vg : Valid g) (ok : Bounded g rs) :
    (∃ x, Outputs (run x g) rs) ↔ ∃ σ, Holds σ (encode m g rs) := by
  constructor
  · rintro ⟨x, h⟩
    obtain ⟨σ, model, _⟩ := (pinned_iff m vg ok x).mp h
    exact ⟨σ, model⟩
  · rintro ⟨σ, h⟩
    exact ⟨project m σ, (pinned_iff m vg ok _).mpr ⟨σ, h, self_pins _ g⟩⟩

/-- End-to-end for supported bit formulas on any earlier well-formed DAG. -/
theorem blast_cnf {g : Graph} (vg : Valid g) (e : Bit) (ok : e.bound ≤ g.length) (x : Values) :
    e.eval (run x g) = true ↔
    ∃ σ, Holds σ (encode m (blast g e).1 [(blast g e).2]) ∧
      Pins x (project m σ) (blast g e).1 := by
  obtain ⟨ext, bound, eq⟩ := blast_sound vg e ok
  have roots : Bounded (blast g e).1 [(blast g e).2] := by simpa [Bounded]
  rw [← pinned_iff m ext.valid roots]
  simp [Outputs, eq]

/-- Clause delta for to_cnf when last_cnf_node equals the old length.
The same numbering must be retained by the builder across both calls. -/
def delta (offset : Nat) : Graph → Formula
  | [] => []
  | t :: rest => delta offset rest ++ clauses m (offset + rest.length + 1) t

theorem delta_exact (g extra : Graph) :
    defs m (extra ++ g) = defs m g ++ delta m g.length extra := by
  induction extra with
  | nil => simp [delta]
  | cons t rest ih =>
    simp only [List.cons_append, defs, ih, delta, List.length_append, List.append_assoc,
      Nat.add_comm rest.length g.length]

/-- Compile one bit per output into a single shared graph. -/
def blastAll (g : Graph) : List Bit → Graph × List Lit
  | [] => (g, [])
  | a :: rest =>
    let (h, r) := blast g a
    let (k, rs) := blastAll h rest
    (k, r :: rs)

theorem blastAll_sound {g : Graph} (vg : Valid g) (bs : List Bit)
    (ok : ∀ a ∈ bs, a.bound ≤ g.length) :
    let (h, rs) := blastAll g bs
    Extends g h ∧ Bounded h rs ∧
      ∀ x, rs.map (Lit.read (run x h)) = bs.map (Bit.eval (run x g)) := by
  induction bs generalizing g with
  | nil => exact ⟨Extends.refl vg, by simp [Bounded], fun _ => rfl⟩
  | cons a bs ih =>
    rw [List.forall_mem_cons] at ok
    obtain ⟨e, bound, eq⟩ := blast_sound vg a ok.1
    specialize ih e.valid (fun b hb => Nat.le_trans (ok.2 b hb) e.size)
    simp only [blastAll, Bounded, List.forall_mem_cons, List.map_cons] at ih ⊢
    obtain ⟨e', bounds, eqs⟩ := ih
    refine ⟨e.trans e', ⟨Nat.le_trans bound e'.size, bounds⟩, fun x => ?_⟩
    rw [read_agree (e'.keep x) _ bound, eq, eqs]
    exact congrArg (List.cons _) (List.map_congr_left (fun b hb => b.stable e x (ok.2 b hb)))

theorem query_iff {g : Graph} (vg : Valid g) (bs : List Bit)
    (ok : ∀ a ∈ bs, a.bound ≤ g.length) (x : Values) :
    (∀ a ∈ bs, a.eval (run x g) = true) ↔
    ∃ σ, Holds σ (encode m (blastAll g bs).1 (blastAll g bs).2) ∧
      Pins x (project m σ) (blastAll g bs).1 := by
  have hb := blastAll_sound vg bs ok
  simp only at hb
  obtain ⟨e, bounds, eq⟩ := hb
  rw [← pinned_iff m e.valid bounds]
  have h := congrArg (fun xs => ∀ b ∈ xs, b = true) (eq x)
  simpa [Outputs] using (iff_of_eq h).symm

end Fission.Solver.AIG
