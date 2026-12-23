import FissionFormal.Solver.Validity

/-! Abstract persistent alias table over materialized scalar roots.
This models capacity, reuse and preservation of old observations.
Allocation, node numbering and the Rust traversal stack remain separate. -/

namespace Fission.Solver.Word
variable {w v : Nat}

structure Cache where
  lookup : ∀ {w}, Expr w → Option (Expr w)
  remaining : Nat

def Cache.empty (n : Nat) : Cache := ⟨fun _ => none, n⟩

def Cache.Sound (s : Cache) : Prop :=
  ∀ {w} {x y : Expr w}, s.lookup x = some y →
    y.valid ∧ ∀ ρ, y.eval ρ = x.eval ρ

def Cache.Extends (s t : Cache) : Prop :=
  ∀ {w} {x y : Expr w}, s.lookup x = some y → t.lookup x = some y

theorem Cache.empty_sound (n : Nat) : (Cache.empty n).Sound := by
  simp [Cache.Sound, Cache.empty]

/-- A full table skips insertion. Existing aliases are never overwritten. -/
def Cache.insert (s : Cache) (x y : Expr w) : Cache :=
  if s.remaining = 0 then s else
  ⟨fun {v} z =>
      match s.lookup z with
      | some old => some old
      | none =>
        if h : w = v then
          if rewidth x h = z then some (rewidth y h) else none
        else none,
    s.remaining - 1⟩

theorem Cache.extends_insert (s : Cache) (x y : Expr w) : s.Extends (s.insert x y) := by
  intro v a b hab
  unfold insert
  split
  · exact hab
  · simp [hab]

theorem Cache.insert_sound {s : Cache} (hs : s.Sound) {x y : Expr w}
    (hv : y.valid) (he : ∀ ρ, y.eval ρ = x.eval ρ) : (s.insert x y).Sound := by
  unfold insert
  split
  · exact hs
  intro v a b h
  dsimp only at h
  split at h
  next z hz =>
    cases h
    exact hs hz
  split at h <;> try contradiction
  subst v
  simp only [rewidth] at h
  by_cases e : x = a
  · subst a
    simp at h
    subst b
    exact ⟨hv, he⟩
  · simp [e] at h

theorem Cache.insert_lookup {s : Cache} {x : Expr w} (y : Expr w)
    (room : s.remaining ≠ 0) (miss : s.lookup x = none) :
    (s.insert x y).lookup x = some y := by
  simp [Cache.insert, room, miss, rewidth]

def intern (A : Analysis) (s : Cache) (x : Expr w) : Cache × Expr w :=
  match s.lookup x with
  | some y => (s, y)
  | none =>
    let y := pass A x
    (s.insert x y, y)

theorem intern_sound {A : Analysis} (ha : A.Sound) {s : Cache} (hs : s.Sound)
    {x : Expr w} (hx : x.valid) :
    let (t, y) := intern A s x
    t.Sound ∧ s.Extends t ∧ y.valid ∧ ∀ ρ, y.eval ρ = x.eval ρ := by
  cases h : s.lookup x with
  | some y =>
    simp only [intern, h]
    exact ⟨hs, fun p => p, hs h⟩
  | none =>
    simp only [intern, h]
    have hv := pass_valid A hx
    have he := pass_sound ha x
    exact ⟨Cache.insert_sound hs hv he, s.extends_insert _ _, hv, he⟩

/-- Failure at either boundary returns the input tree, even if a
successful insertion preceded a materialization failure. -/
def run (A : Analysis) (s : Cache) (x : Expr w) (canIntern canRead : Bool) :
    Cache × Expr w :=
  if canIntern then
    let (t, y) := intern A s x
    (t, if canRead then y else x)
  else (s, x)

theorem run_sound {A : Analysis} (ha : A.Sound) {s : Cache} (hs : s.Sound)
    {x : Expr w} (hx : x.valid) (canIntern canRead : Bool) :
    let (t, y) := run A s x canIntern canRead
    t.Sound ∧ s.Extends t ∧ y.valid ∧ ∀ ρ, y.eval ρ = x.eval ρ := by
  cases canIntern
  · exact ⟨hs, fun p => p, hx, fun _ => rfl⟩
  have h := intern_sound ha hs hx
  cases canRead
  · exact ⟨h.1, h.2.1, hx, fun _ => rfl⟩
  · exact h

end Fission.Solver.Word
