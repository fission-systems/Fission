import FissionFormal.Solver.DAGFacts

/-! Checked canonical insertion, after rewrite and alias misses. -/
namespace Fission.Solver.Word.DAG
variable {w : Nat} {s : Store} {e : Expr w}

def Preserves (s t : Store) : Prop :=
  ∀ {n} {x : Expr n} {a}, s.lookup x = some a → t.lookup x = some a

def ready (s : Store) (e : Expr w) : Bool :=
  (children e).all fun c => (s.lookup c.2).isSome

def fresh (s : Store) (e : Expr w) : Cell w :=
  ⟨s.next, finish s.mode (transfer s e)⟩

def push (s : Store) (e : Expr w) : Store :=
  { s with
    next := s.next + 1
    keyAt := fun i => if i = s.next then some e.key else s.keyAt i
    lookup := fun {n} x =>
      if h : w = n then
        if rewidth e h = x then some (h ▸ fresh s e) else s.lookup x
      else s.lookup x }

theorem pushed (s : Store) (e : Expr w) : (push s e).lookup e = some (fresh s e) := by
  simp [push, rewidth]

theorem push_preserves (miss : s.lookup e = none) : Preserves s (push s e) := by
  intro n x a hit
  simp only [push]
  split
  · subst n
    simp only [rewidth]
    by_cases eq : e = x
    · subst x
      simp [miss] at hit
    · simpa [eq] using hit
  · exact hit

theorem push_sound (hs : Sound s) (miss : s.lookup e = none)
    (valid : e.valid) (deps : ready s e) (room : s.next < 2^32 - 1) :
    Sound (push s e) := by
  have keep : Preserves s (push s e) := push_preserves miss
  constructor
  · exact room
  · intro n x a hit
    have old (h : s.lookup x = some a) : Live (push s e) x a := by
      obtain ⟨vx, lt, key, prev, sound⟩ := hs.live h
      refine ⟨vx, Nat.lt_succ_of_lt lt, ?_, ?_, sound⟩
      · simp [push, Nat.ne_of_lt lt, key]
      · intro c hc
        obtain ⟨b, hb, bound⟩ := prev c hc
        exact ⟨b, keep hb, bound⟩
    simp only [push] at hit
    split at hit
    · subst n
      simp only [rewidth] at hit
      by_cases eq : e = x
      · subst x
        simp at hit
        subst a
        refine ⟨valid, Nat.lt_succ_self _, by simp [push, fresh], ?_,
          fun ρ => finish_sound _ (transfer_sound hs e ρ)⟩
        intro c hc
        obtain ⟨b, hb⟩ := Option.isSome_iff_exists.mp (List.all_eq_true.mp deps c hc)
        exact ⟨b, keep hb, (hs.live hb).2.1⟩
      · exact old (by simpa [eq] using hit)
    · exact old hit
  · intro i hi
    by_cases last : i = s.next
    · exact ⟨⟨w,e⟩, fresh s e, pushed s e, last.symm⟩
    · change i < s.next + 1 at hi
      obtain ⟨r, a, h, hid⟩ := hs.dense i (by omega)
      exact ⟨r, a, keep h, hid⟩

/-- The limit is the exclusive absolute frontier for this query.
A hit needs no room. The all-ones u32 ID is reserved. -/
def insert (s : Store) (limit : Nat) (e : Expr w) : Store × Option Nat :=
  match s.lookup e with
  | some a => (s, some a.id)
  | none =>
    if e.valid && ready s e && decide (s.next < limit) && decide (s.next < 2^32 - 1)
    then (push s e, some s.next)
    else (s, none)

theorem hit_reused {a : Cell w} (hit : s.lookup e = some a) (limit : Nat) :
    insert s limit e = (s, some a.id) := by
  simp [insert, hit]

/-- A miss succeeds exactly for a valid scalar expression with allocated
operands and room under both limits. -/
theorem miss_iff (miss : s.lookup e = none) (limit : Nat) :
    (insert s limit e).2 = some s.next ↔
      e.valid ∧ (∀ c ∈ children e, ∃ b, s.lookup c.2 = some b) ∧
      s.next < limit ∧ s.next < 2^32 - 1 := by
  simp only [insert, miss]
  split <;> simp_all [ready, List.all_eq_true, Option.isSome_iff_exists, and_assoc]

theorem insert_sound (hs : Sound s) (limit : Nat) (e : Expr w) :
    let (t, result) := insert s limit e
    Sound t ∧ Preserves s t ∧ t.mode = s.mode ∧
      match result with
      | none => t = s
      | some i => ∃ a, t.lookup e = some a ∧ a.id = i := by
  cases hit : s.lookup e with
  | some a =>
    simp only [insert, hit]
    exact ⟨hs, fun h => h, trivial, a, rfl, rfl⟩
  | none =>
    simp only [insert, hit]
    split
    · rename_i h
      simp only [Bool.and_eq_true, decide_eq_true_eq] at h
      exact ⟨push_sound hs hit h.1.1.1 h.1.1.2 h.2, push_preserves hit, rfl,
        fresh s e, pushed s e, rfl⟩
    · exact ⟨hs, fun h => h, rfl, rfl⟩

/-- A successful returned ID names exactly the requested root. -/
theorem result_sound (hs : Sound s) {limit i : Nat}
    (ok : (insert s limit e).2 = some i) :
    let t := (insert s limit e).1
    t.keyAt i = some e.key ∧ ∃ a, t.lookup e = some a ∧ a.id = i ∧
      ∀ ρ, a.facts.contains (e.eval ρ) := by
  have h := insert_sound hs limit e
  cases eq : insert s limit e with
  | mk t r =>
    rw [eq] at h ok
    cases ok
    obtain ⟨ht, _, _, a, hit, rfl⟩ := h
    exact ⟨(ht.live hit).2.2.1, a, hit, rfl, (ht.live hit).2.2.2.2⟩

/-- Other manager state (including aliases and already lowered wires)
must also be pristine to allow a change. Equal settings are a no-op. -/
def configure (s : Store) (pristine : Bool) (m : Mode) : Store × Bool :=
  if m = s.mode then (s, true)
  else if pristine && s.next == 0 then (empty m, true) else (s, false)

theorem frozen (s : Store) (pristine : Bool) (m : Mode)
    (busy : s.next ≠ 0 ∨ pristine = false) :
    configure s pristine m = (s, decide (m = s.mode)) := by
  rcases busy with h | h <;> by_cases hm : m = s.mode <;> simp [configure, h, hm]

theorem configure_sound (hs : Sound s) (pristine : Bool) (m : Mode) :
    Sound (configure s pristine m).1 ∧ Preserves s (configure s pristine m).1 := by
  unfold configure
  split
  · exact ⟨hs, fun h => h⟩
  split
  · rename_i h
    have zero : s.next = 0 := by simpa using (Bool.and_eq_true_iff.mp h).2
    refine ⟨empty_sound _, ?_⟩
    intro n x a hit
    have impossible := (hs.live hit).2.1
    simp [zero] at impossible
  · exact ⟨hs, fun h => h⟩

inductive Event where
  | put (limit : Nat) (r : Root)
  | setMode (pristine : Bool) (m : Mode)

def step (s : Store) : Event → Store
  | .put limit r => (insert s limit r.2).1
  | .setMode p m => (configure s p m).1

theorem step_sound (hs : Sound s) (op : Event) :
    Sound (step s op) ∧ Preserves s (step s op) := by
  cases op with
  | put limit r =>
    have h := insert_sound hs limit r.2
    cases eq : insert s limit r.2 with
    | mk t result =>
      rw [eq] at h
      simp only [step, eq]
      exact ⟨h.1, h.2.1⟩
  | setMode p m => exact configure_sound hs p m

theorem trace_sound (hs : Sound s) (ops : List Event) :
    Sound (ops.foldl step s) ∧ Preserves s (ops.foldl step s) := by
  induction ops generalizing s with
  | nil => exact ⟨hs, fun h => h⟩
  | cons op rest ih =>
    obtain ⟨ht, keep⟩ := step_sound hs op
    obtain ⟨hu, later⟩ := ih ht
    exact ⟨hu, fun h => later (keep h)⟩

/-- Old IDs continue to denote the same typed expression, including
variable identity. New lookups at an old ID must therefore agree. -/
theorem old_value (hs : Sound s) (ops : List Event)
    {v : Nat} {x : Expr v} {a : Cell w} {b : Cell v}
    (before : s.lookup e = some a) (after : (ops.foldl step s).lookup x = some b)
    (same : a.id = b.id) (ρ : Env) :
    w = v ∧ (e.eval ρ).toNat = (x.eval ρ).toNat := by
  obtain ⟨ht, keep⟩ := trace_sound hs ops
  obtain ⟨rfl, he⟩ := unique ht (keep before) after same
  rw [eq_of_heq he]
  exact ⟨rfl, rfl⟩

/-- The fact-provider premise of the word pass follows from the trace,
including failed insertions, misses and mode change requests. -/
theorem pass_after (m : Mode) (ops : List Event) (e : Expr w) (ρ : Env) :
    (pass (analysis (ops.foldl step (empty m))) e).eval ρ = e.eval ρ :=
  pass_sound (analysis_sound (trace_sound (empty_sound m) ops).1) e ρ

/-- Compose canonical facts with the separate materialized alias cache.
The latter may hit, decline insertion or encounter a failed read. -/
theorem run_after (m : Mode) (ops : List Event) {aliases : Cache}
    (ha : aliases.Sound) (he : e.valid) (canIntern canRead : Bool) :
    let (t, y) := run (analysis (ops.foldl step (empty m))) aliases e canIntern canRead
    t.Sound ∧ aliases.Extends t ∧ y.valid ∧ ∀ ρ, y.eval ρ = e.eval ρ :=
  run_sound (analysis_sound (trace_sound (empty_sound m) ops).1) ha he canIntern canRead

end Fission.Solver.Word.DAG
