import FissionFormal.PCode.Execution

/-! What a run lets an observer see: the final bytes, how many instructions
completed, why it stopped, and which byte was refused first. -/

namespace Fission.PCode.Execution

/-- The first byte of a range, in address order, that the layout refuses. -/
def refused (l : Layout) (a : Access) (p : Loc) (n : Nat) : Option Nat :=
  ((List.range n).find? fun i => !l.permits a p.space (p.offset + i)).map (p.offset + ·)

theorem refused_spec (l : Layout) (a : Access) (p : Loc) (n x : Nat) :
    refused l a p n = some x ↔
      p.offset ≤ x ∧ x < p.offset + n ∧ l.permits a p.space x = false ∧
        ∀ y, p.offset ≤ y → y < x → l.permits a p.space y = true := by
  simp only [refused, Option.map_eq_some_iff, List.find?_range_eq_some]
  constructor
  · rintro ⟨i, ⟨hp, hi, before⟩, rfl⟩
    refine ⟨by omega, by simpa using hi, by simpa using hp, fun y low high => ?_⟩
    have := before (y - p.offset) (by omega)
    simpa [Nat.add_sub_of_le low] using this
  · rintro ⟨low, high, hp, before⟩
    refine ⟨x - p.offset, ⟨?_, ?_, fun j hj => ?_⟩, by omega⟩
    · simpa [Nat.add_sub_of_le low] using hp
    · simp only [List.mem_range]; omega
    · simpa using before (p.offset + j) (by omega) (by omega)

/-- A denial names the requested range, and that range has a first refused byte. -/
theorem check_denied (l : Layout) (a b : Access) (p q : Loc) (n : Nat) :
    check l a p n = some (.denied b q) ↔
      b = a ∧ q = p ∧ p.offset + n ≤ 2^64 ∧ ∃ x, refused l a p n = some x := by
  have exists_refused : (∃ x, refused l a p n = some x) ↔
      ¬ (List.range n).all (fun i => l.permits a p.space (p.offset + i)) := by
    rw [← Option.isSome_iff_exists]
    simp [refused]
  rw [exists_refused]
  unfold check
  split
  · rename_i past
    exact ⟨nofun, fun h => absurd h.2.2.1 (Nat.not_le.mpr past)⟩
  · rename_i inside
    split
    · rename_i allowed
      exact ⟨nofun, fun h => absurd allowed h.2.2.2⟩
    · rename_i bad
      constructor
      · intro h
        cases h
        exact ⟨rfl, rfl, Nat.not_lt.mp inside, bad⟩
      · rintro ⟨rfl, rfl, _⟩
        rfl

/-- `completed` counts the instructions that committed. `refused` is the
address of the first refused byte when the stop is a denial. -/
structure Outcome where
  state : State
  completed : Nat
  stop : Option Stop
  refused : Option Nat

/-- How many bytes an operation reads per operand, and how many it writes. -/
def Op.width (_ : Op n m) : Access → Nat
  | .read => n
  | .write => m

def Fault.byte (l : Layout) (width : Access → Nat) : Fault → Option Nat
  | .denied a p => Execution.refused l a p (width a)
  | _ => none

def observe (l : Layout) (s : State) : List Instr → Outcome
  | [] => ⟨s, 0, none, none⟩
  | .unsupported :: _ => ⟨s, 0, some .unsupported, none⟩
  | .scalar _ op :: rest =>
    match execute l s op with
    | .ok t => { observe l t rest with completed := (observe l t rest).completed + 1 }
    | .error f => ⟨s, 0, some (.fault f), f.byte l op.width⟩

/-- Observation adds facts to `run` and changes none of its results. -/
theorem observe_run (l : Layout) (s : State) (xs : List Instr) :
    ((observe l s xs).state, (observe l s xs).stop) = run l s xs := by
  induction xs generalizing s with
  | nil => rfl
  | cons i xs ih =>
    cases i with
    | unsupported => rfl
    | scalar n op => cases h : execute l s op <;> simp [observe, run, h, ih]

/-- The final state is exactly what the counted prefix computes on its own. -/
theorem observe_prefix (l : Layout) (s : State) (xs : List Instr) :
    run l s (xs.take (observe l s xs).completed) = ((observe l s xs).state, none) := by
  induction xs generalizing s with
  | nil => rfl
  | cons i xs ih =>
    cases i with
    | unsupported => rfl
    | scalar n op => cases h : execute l s op <;> simp [observe, run, h, ih]

/-- Without a stop every instruction completed. -/
theorem observe_complete (l : Layout) (s : State) (xs : List Instr)
    (h : (observe l s xs).stop = none) : (observe l s xs).completed = xs.length := by
  induction xs generalizing s with
  | nil => rfl
  | cons i xs ih =>
    cases i with
    | unsupported => simp [observe] at h
    | scalar n op =>
      cases he : execute l s op with
      | error f => simp [observe, he] at h
      | ok t =>
        simp only [observe, he] at h ⊢
        simp [ih t h]

/-- Operand reads and the final write are the only sources of a denial, and
each checks a range as wide as its access. -/
theorem execute_denied {op : Op n m} (h : execute l s op = .error (.denied a p)) :
    check l a p (op.width a) = some (.denied a p) := by
  have fetched : ∀ q, fetch l s q n = .error (.denied a p) →
      check l a p (op.width a) = some (.denied a p) := by
    intro q hq
    unfold fetch at hq
    split at hq
    · rename_i f hc
      cases hq
      obtain ⟨rfl, rfl, _⟩ := (check_denied ..).mp hc
      exact hc
    · cases hq
  have read : ∀ x : Input n, operand l s x = .error (.denied a p) →
      check l a p (op.width a) = some (.denied a p) := by
    intro x hx
    cases x with
    | imm => cases hx
    | slot src => exact fetched _ hx
  have evaluated : eval l s op = .error (.denied a p) →
      check l a p (op.width a) = some (.denied a p) := by
    intro he
    cases op with
    | copy _ x => exact read x he
    | store _ x => exact read x he
    | load _ ptr => exact fetched _ he
    | intAdd _ x y | test _ _ x y =>
      simp only [eval] at he
      cases hx : operand l s x with
      | error f => rw [hx] at he; cases he; exact read x hx
      | ok v =>
        cases hy : operand l s y with
        | error f => rw [hx, hy] at he; cases he; exact read y hy
        | ok w => rw [hx, hy] at he; cases he
  unfold execute at h
  split at h
  · split at h
    · rename_i he
      cases h
      exact evaluated he
    · split at h
      · rename_i hc
        cases h
        obtain ⟨rfl, rfl, _⟩ := (check_denied ..).mp hc
        exact hc
      · cases h
  · cases h

/-- A run stopped by a denial reports a byte the layout refuses, and every
earlier byte of the requested range was allowed. -/
theorem observe_refused (l : Layout) (s : State) (xs : List Instr)
    (h : (observe l s xs).stop = some (.fault (.denied a p))) :
    ∃ x, (observe l s xs).refused = some x ∧ p.offset ≤ x ∧
      l.permits a p.space x = false ∧
      ∀ y, p.offset ≤ y → y < x → l.permits a p.space y = true := by
  induction xs generalizing s with
  | nil => simp [observe] at h
  | cons i xs ih =>
    cases i with
    | unsupported => simp [observe] at h
    | scalar n op =>
      cases he : execute l s op with
      | ok t =>
        simp only [observe, he] at h ⊢
        exact ih t h
      | error f =>
        simp only [observe, he, Option.some.injEq, Stop.fault.injEq] at h ⊢
        subst h
        obtain ⟨_, _, _, x, hx⟩ := (check_denied ..).mp (execute_denied he)
        obtain ⟨low, _, bad, before⟩ := (refused_spec ..).mp hx
        exact ⟨x, hx, low, bad, before⟩

end Fission.PCode.Execution
